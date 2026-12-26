//! Bounded userspace scans keep full-table walks off the packet path.
use std::{io, mem::size_of, os::fd::{AsFd, AsRawFd}, time::{Duration, Instant}};
use aya::{Ebpf, Pod, maps::{Map, MapData}};
#[cfg(test)]
use aya::maps::HashMap;
use clash_ebpf_common::{FlowTrackEntry, RedirectTuple, UdpReplyEntry, UdpReplyKey,
    TrackingGcRequest, GC_BATCH_SIZE, GC_FLOW, GC_UDP_REPLY,
    tracking::{Transition, gc_transition, udp_reply_expired}};
use std::{
    sync::mpsc::{self, RecvTimeoutError, SyncSender},
    thread::{Builder, JoinHandle},
};
use tracing::warn;
use crate::tcp_owners::{TcpOwners, requires_lease};
use super::{BpfBatchAttr, bpf_batch_syscall, tracking_gc_program::GcProgram};

const BPF_MAP_LOOKUP_BATCH: libc::c_long = 24;
// Bound time excluding accept/drop even when many abandoned proxy flows expire.
const LEASE_BATCH: usize = 16;
const CHUNK: usize = 512;
const SCAN_BUDGET: Duration = Duration::from_millis(300);
#[path = "tracking_gc_schedule.rs"]
mod schedule;
use schedule::{Retry, Schedule};

trait GcValue<K>: Pod {
    fn request(&self, key: &K) -> TrackingGcRequest;
}

impl GcValue<RedirectTuple> for FlowTrackEntry {
    fn request(&self, key: &RedirectTuple) -> TrackingGcRequest {
        TrackingGcRequest { tuple: *key, generation: self.generation,
            activity: self.activity(), kind: GC_FLOW, _pad: 0 }
    }
}

impl GcValue<UdpReplyKey> for UdpReplyEntry {
    fn request(&self, key: &UdpReplyKey) -> TrackingGcRequest {
        TrackingGcRequest { tuple: RedirectTuple { src_ip: key.client_ip,
            src_port: key.client_port, ip_version: key.ip_version,
            ..RedirectTuple::default() }, generation: self.generation,
            activity: self.last_seen_ns, kind: GC_UDP_REPLY, _pad: 0 }
    }
}

struct Scanner<K, V> {
    owners: TcpOwners,
    data: MapData,
    name: &'static str,
    retry: Retry,
    schedule: Schedule,
    next_at: u64,
    #[cfg(test)]
    map: HashMap<MapData, K, V>,
    cursor: Option<u32>,
    entries: usize,
    capacity: u32,
    keys: Vec<K>,
    values: Vec<V>,
    requests: Vec<TrackingGcRequest>,
    leased: Vec<TrackingGcRequest>,
}

impl<K: Pod + Default, V: Pod + Default> Scanner<K, V> {
    fn new(bpf: &Ebpf, name: &'static str) -> Result<Self, String> {
        let Some(Map::HashMap(map)) = bpf.map(name) else {
            return Err(format!("missing hash map {name}"));
        };
        let info = map.info().map_err(|e| e.to_string())?;
        if info.key_size() as usize != size_of::<K>()
            || info.value_size() as usize != size_of::<V>()
        {
            return Err(format!(
                "incompatible hash map {name} ABI: kernel=({},{}) userspace=({},{})",
                info.key_size(), info.value_size(), size_of::<K>(), size_of::<V>()
            ));
        }
        let capacity = info.max_entries();
        if capacity == 0 {
            return Err(format!("hash map {name} has zero capacity"));
        }
        let owned = map.fd().as_fd().try_clone_to_owned().map_err(|e| e.to_string())?;
        let data = MapData::from_fd(owned).map_err(|e| e.to_string())?;
        #[cfg(test)]
        let map = {
            let fd = data.fd().as_fd().try_clone_to_owned().map_err(|e| e.to_string())?;
            HashMap::try_from(Map::HashMap(MapData::from_fd(fd).map_err(|e| e.to_string())?))
                .map_err(|e| e.to_string())?
        };
        Ok(Self { owners: TcpOwners::default(), data, name, retry: Retry::default(),
            schedule: Schedule::new(), next_at: 0,
            #[cfg(test)] map, cursor: None, entries: 0, capacity, keys: vec![K::default(); CHUNK],
            values: vec![V::default(); CHUNK], requests: Vec::with_capacity(GC_BATCH_SIZE),
            leased: Vec::new() })
    }

    fn usage_percent(&self) -> u64 {
        self.entries as u64 * 100 / self.capacity as u64
    }

    fn flush(&mut self, gc: &mut GcProgram) -> Result<(), String> {
        if self.requests.is_empty() { return Ok(()); }
        self.entries = self.entries.saturating_sub(gc.run(&self.requests)? as usize);
        self.requests.clear();
        Ok(())
    }

    fn flush_leased(&mut self, gc: &mut GcProgram) -> Result<(), String> {
        if self.leased.is_empty() { return Ok(()); }
        let deleted = self.owners.collect(&mut self.leased, |batch| gc.run(batch))?;
        self.entries = self.entries.saturating_sub(deleted as usize);
        self.leased.clear();
        Ok(())
    }

    fn advance(&mut self, gc: &mut GcProgram, now: u64,
        candidate: impl FnMut(&K, &V) -> bool,
    ) where V: GcValue<K> {
        if now < self.next_at { return; }
        let delay = match self.step(gc, candidate) {
            Err(error) => {
                // A failed GC run may leave a full batch and an advanced cursor.
                self.requests.clear();
                self.leased.clear();
                self.cursor = None;
                self.entries = 0;
                let delay = self.retry.failed();
                warn!("{} cleanup failed, retrying in {delay:?}: {error}", self.name);
                delay
            }
            Ok(()) if self.cursor.is_some() => return,
            Ok(()) => {
                self.retry.reset();
                self.schedule.update(self.usage_percent(), self.entries == 0);
                self.schedule.pause()
            }
        };
        self.next_at = now.saturating_add(delay.as_nanos() as u64);
    }

    fn step(&mut self, gc: &mut GcProgram,
        mut candidate: impl FnMut(&K, &V) -> bool,
    ) -> Result<(), String> where V: GcValue<K> {
        if self.cursor.is_none() { self.entries = 0; }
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
        self.entries += attr.count as usize;
        for index in 0..attr.count as usize {
            let key = &self.keys[index];
            let observed = &self.values[index];
            if !candidate(key, observed) { continue; }
            // The BPF collector rechecks incarnation, activity and expiry while
            // excluding packet writers through the same bucket gate.
            let request = observed.request(key);
            if requires_lease(&request) {
                // Keep live connections out of the small guarded batches.
                // collect() checks again under the admission lock.
                if self.owners.is_owned(&request) { continue; }
                self.leased.push(request);
                if self.leased.len() == LEASE_BATCH { self.flush_leased(gc)?; }
            } else {
                self.requests.push(request);
                if self.requests.len() == GC_BATCH_SIZE { self.flush(gc)?; }
            }
        }
        self.flush(gc)?;
        self.flush_leased(gc)
    }
}

pub(super) struct Collector {
    program: GcProgram,
    flows: Scanner<RedirectTuple, FlowTrackEntry>,
    replies: Scanner<UdpReplyKey, UdpReplyEntry>,
}

impl Collector {
    pub(super) fn new(bpf: &mut Ebpf) -> Result<Self, String> {
        let program = GcProgram::new(bpf)?;
        Ok(Self { program,
            flows: Scanner::new(bpf, "FLOW_TRACK")?,
            replies: Scanner::new(bpf, "UDP_REPLY_TRACK")? })
    }

    fn step(&mut self, now: u64, budget: Duration) -> Duration {
        let start = Instant::now();
        self.flows.owners.reap(start);
        let seconds = (now / 1_000_000_000) as u32;
        loop {
            // Interleave one whole batch per due map. Never suspend a batch
            // between advancing its kernel cursor and flushing its candidates.
            self.flows.advance(&mut self.program, now, |key, entry| {
                gc_transition(entry.activity(), seconds, key.proto == 17) != Transition::Keep
            });
            self.replies.advance(&mut self.program, now, |_, entry| {
                udp_reply_expired(entry.last_seen_ns, now)
            });
            if self.flows.next_at > now && self.replies.next_at > now { break; }
            if start.elapsed() >= budget {
                // Resume unfinished scans at the pressure cadence without
                // counting a partial sweep as an occupancy sample.
                for deadline in [&mut self.flows.next_at, &mut self.replies.next_at] {
                    if *deadline <= now {
                        *deadline = now.saturating_add(schedule::PRESSURE.as_nanos() as u64);
                    }
                }
                break;
            }
        }
        let next = self.flows.next_at.min(self.replies.next_at);
        Duration::from_nanos(next.saturating_sub(now))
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

pub(super) struct Worker {
    stop: SyncSender<()>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stop.try_send(());
        if let Some(thread) = self.thread.take() && thread.join().is_err() {
            warn!("tracking GC thread panicked");
        }
    }
}

pub(super) fn start(mut collector: Collector, owners: TcpOwners) -> Result<Worker, String> {
    collector.flows.owners = owners;
    let (stop, rx) = mpsc::sync_channel(1);
    let thread = Builder::new().name("ebpf-tracking".into()).spawn(move || {
        let mut retry = Retry::default();
        loop {
            let start = Instant::now();
            let delay = match monotonic_ns() {
                Ok(now) => {
                    retry.reset();
                    collector.step(now, SCAN_BUDGET)
                }
                Err(error) => {
                    let delay = retry.failed();
                    warn!("tracking clock failed, retrying in {delay:?}: {error}");
                    delay
                }
            };
            if rx.recv_timeout(delay.saturating_sub(start.elapsed()))
                != Err(RecvTimeoutError::Timeout) { break; }
        }
    }).map_err(|e| format!("start tracking GC: {e}"))?;
    Ok(Worker { stop, thread: Some(thread) })
}

#[cfg(test)]
#[path = "tracking_gc_tests.rs"]
mod tests;
