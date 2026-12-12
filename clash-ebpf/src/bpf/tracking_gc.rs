//! Bounded userspace scans keep full-table walks off the packet path.
use std::{io, os::fd::{AsFd, AsRawFd}, time::Duration};
use aya::{Ebpf, Pod, maps::{Map, MapData}};
#[cfg(test)]
use aya::maps::HashMap;
use clash_ebpf_common::{FlowTrackEntry, RedirectTuple, UdpReplyEntry, UdpReplyKey,
    TrackingGcRequest, GC_BATCH_SIZE, GC_FLOW, GC_UDP_REPLY,
    tracking::{Transition, gc_transition}};
use tokio::{task::{AbortHandle, spawn_blocking}, time::sleep};
use tracing::warn;
use super::{BpfBatchAttr, bpf_batch_syscall, tracking_gc_program::GcProgram};

const BPF_MAP_LOOKUP_BATCH: libc::c_long = 24;
const CHUNK: usize = 512;
const BATCH_PAUSE: Duration = Duration::from_millis(100);
#[path = "tracking_gc_schedule.rs"]
mod schedule;
use schedule::{Retry, Schedule};

trait GcValue<K>: Pod {
    fn request(&self, key: &K, now_ns: u64) -> TrackingGcRequest;
}

impl GcValue<RedirectTuple> for FlowTrackEntry {
    fn request(&self, key: &RedirectTuple, now_ns: u64) -> TrackingGcRequest {
        TrackingGcRequest { tuple: *key, generation: self.generation,
            activity: self.activity(), now_ns, kind: GC_FLOW, _pad: 0 }
    }
}

impl GcValue<UdpReplyKey> for UdpReplyEntry {
    fn request(&self, key: &UdpReplyKey, now_ns: u64) -> TrackingGcRequest {
        TrackingGcRequest { tuple: RedirectTuple { src_ip: key.client_ip,
            src_port: key.client_port, ip_version: key.ip_version,
            ..RedirectTuple::default() }, generation: self.generation,
            activity: self.last_seen_ns, now_ns, kind: GC_UDP_REPLY, _pad: 0 }
    }
}

struct Scanner<K, V> {
    data: MapData,
    name: &'static str,
    retry: Retry,
    retry_at: u64,
    #[cfg(test)]
    map: HashMap<MapData, K, V>,
    cursor: Option<u32>,
    complete: bool,
    entries: usize,
    capacity: u32,
    keys: Vec<K>,
    values: Vec<V>,
    requests: Vec<TrackingGcRequest>,
}

impl<K: Pod + Default, V: Pod + Default> Scanner<K, V> {
    fn new(bpf: &Ebpf, name: &'static str) -> Result<Self, String> {
        let Some(Map::HashMap(map)) = bpf.map(name) else {
            return Err(format!("missing hash map {name}"));
        };
        let capacity = map.info().map_err(|e| e.to_string())?.max_entries();
        let owned = map.fd().as_fd().try_clone_to_owned().map_err(|e| e.to_string())?;
        let data = MapData::from_fd(owned).map_err(|e| e.to_string())?;
        #[cfg(test)]
        let map = {
            let fd = data.fd().as_fd().try_clone_to_owned().map_err(|e| e.to_string())?;
            HashMap::try_from(Map::HashMap(MapData::from_fd(fd).map_err(|e| e.to_string())?))
                .map_err(|e| e.to_string())?
        };
        Ok(Self { data, name, retry: Retry::default(), retry_at: 0,
            #[cfg(test)] map, cursor: None, complete: false, entries: 0, capacity, keys: vec![K::default(); CHUNK],
            values: vec![V::default(); CHUNK], requests: Vec::with_capacity(GC_BATCH_SIZE) })
    }

    fn restart(&mut self) {
        // A failed test run can leave a full batch and an advanced cursor.
        // Rescan from scratch so neither the count nor old requests carry over.
        self.requests.clear();
        self.cursor = None;
        self.complete = false;
        self.entries = 0;
    }

    fn usage_percent(&self) -> u64 {
        self.entries as u64 * 100 / self.capacity as u64
    }

    fn flush(&mut self, gc: &mut GcProgram) -> Result<(), String> {
        if self.requests.is_empty() { return Ok(()); }
        let deleted = gc.run(&self.requests)?;
        self.entries -= deleted.count_ones() as usize;
        self.requests.clear();
        Ok(())
    }

    fn advance(&mut self, gc: &mut GcProgram, now: u64,
        candidate: impl FnMut(&K, &V) -> bool,
    ) where V: GcValue<K> {
        if now < self.retry_at { return; }
        self.retry_at = 0;
        if let Err(error) = self.step(gc, now, candidate) {
            self.restart();
            let delay = self.retry.failed();
            self.retry_at = now.saturating_add(delay.as_nanos() as u64);
            warn!("{} cleanup failed, retrying in {delay:?}: {error}", self.name);
        } else if self.complete {
            self.retry.reset();
        }
    }

    fn step(&mut self, gc: &mut GcProgram, now_ns: u64,
        mut candidate: impl FnMut(&K, &V) -> bool,
    ) -> Result<(), String> where V: GcValue<K> {
        if self.complete { return Ok(()); }
        let mut next = 0u32;
        let mut attr = BpfBatchAttr {
            in_batch: self.cursor.as_ref().map_or(0, |cursor| cursor as *const u32 as u64),
            out_batch: &mut next as *mut u32 as u64,
            keys: self.keys.as_mut_ptr() as u64,
            values: self.values.as_mut_ptr() as u64,
            count: CHUNK as u32, map_fd: self.data.fd().as_fd().as_raw_fd() as u32,
            elem_flags: 0, flags: 0,
        };
        // Hash batch cursors are u32 bucket positions. Buffers hold CHUNK fully
        // initialized Pod values and remain alive for the synchronous syscall.
        // ENOENT may still return the last partial batch; other errors expose no
        // usable output. Batch lookup is supported since Linux 5.6, and is
        // required for this bounded collector.
        let result = unsafe { bpf_batch_syscall(BPF_MAP_LOOKUP_BATCH, &mut attr) };
        let done = result == Err(libc::ENOENT as i64);
        if let Err(errno) = result {
            if !done {
                self.cursor = None;
                return Err(format!("tracking batch lookup: {}", io::Error::from_raw_os_error(errno as i32)));
            }
        }
        self.cursor = if done { None } else { Some(next) };
        self.complete = done;
        self.entries += attr.count as usize;
        for index in 0..attr.count as usize {
            let key = &self.keys[index];
            let observed = &self.values[index];
            if !candidate(key, observed) { continue; }
            // The BPF collector rechecks incarnation, activity and expiry while
            // excluding packet writers through the same bucket gate.
            self.requests.push(observed.request(key, now_ns));
            if self.requests.len() == GC_BATCH_SIZE { self.flush(gc)?; }
        }
        self.flush(gc)
    }
}

struct Collector {
    program: GcProgram,
    schedule: Schedule,
    pause: Duration,
    flows: Scanner<RedirectTuple, FlowTrackEntry>,
    replies: Scanner<UdpReplyKey, UdpReplyEntry>,
}

impl Collector {
    fn new(bpf: &mut Ebpf) -> Result<Self, String> {
        let program = GcProgram::new(bpf)?;
        Ok(Self { program, schedule: Schedule::new(), pause: BATCH_PAUSE,
            flows: Scanner::new(bpf, "FLOW_TRACK")?,
            replies: Scanner::new(bpf, "UDP_REPLY_TRACK")? })
    }

    fn step(&mut self, now: u64) {
        // A scanner in backoff does not hold up its peer's next sweep.
        if (self.flows.complete || self.flows.retry_at != 0)
            && (self.replies.complete || self.replies.retry_at != 0)
        {
            if self.flows.complete { self.flows.restart(); }
            if self.replies.complete { self.replies.restart(); }
        }
        let seconds = (now / 1_000_000_000) as u32;
        self.flows.advance(&mut self.program, now, |key, entry| {
            gc_transition(entry.activity(), seconds, key.proto == 17) != Transition::Keep
        });
        self.replies.advance(&mut self.program, now, |_, entry| {
            now.saturating_sub(entry.last_seen_ns) > 121_000_000_000
        });

        let scanning = (!self.flows.complete && self.flows.retry_at == 0)
            || (!self.replies.complete && self.replies.retry_at == 0);
        self.pause = if scanning {
            BATCH_PAUSE
        } else if self.flows.complete || self.replies.complete {
            let usage = self.flows.usage_percent().max(self.replies.usage_percent());
            let empty = self.flows.complete && self.replies.complete
                && self.flows.entries == 0 && self.replies.entries == 0;
            self.schedule.update(usage, empty);
            self.schedule.pause()
        } else {
            Duration::MAX
        };
        for deadline in [self.flows.retry_at, self.replies.retry_at] {
            if deadline != 0 {
                self.pause = self.pause.min(Duration::from_nanos(deadline.saturating_sub(now)));
            }
        }
    }
}

fn monotonic_ns() -> Result<u64, String> {
    let mut clock = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // Same CLOCK_MONOTONIC time domain as bpf_ktime_get_ns (excludes suspend).
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock) } != 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(clock.tv_sec as u64 * 1_000_000_000 + clock.tv_nsec as u64)
}

pub(super) fn start(bpf: &mut Ebpf) -> Result<AbortHandle, String> {
    let mut collector = Collector::new(bpf)?;
    let task = tokio::spawn(async move {
        let mut retry = Retry::default();
        loop {
            let pause = match spawn_blocking(move || {
                let result = monotonic_ns().map(|now| collector.step(now));
                (collector, result)
            }).await {
                Ok((returned, result)) => {
                    collector = returned;
                    if let Err(error) = result {
                        let delay = retry.failed();
                        warn!("tracking clock failed, retrying in {delay:?}: {error}");
                        delay
                    } else {
                        retry.reset();
                        collector.pause
                    }
                }
                Err(error) => { warn!("eBPF tracking cleanup worker failed: {error}"); break; }
            };
            sleep(pause).await;
        }
    });
    Ok(task.abort_handle())
}

#[cfg(test)]
#[path = "tracking_gc_tests.rs"]
mod tests;
