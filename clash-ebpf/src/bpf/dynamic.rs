//! Dynamic LRU updates are serialized by the manager's state lock.
use super::{BpfBatchAttr, bpf_batch_syscall};
use aya::{Ebpf, Pod, maps::{HashMap, Map, MapError}};
use std::{net::{Ipv4Addr, Ipv6Addr}, os::fd::{AsFd, AsRawFd}};

const UPDATE: libc::c_long = 26;
const DELETE: libc::c_long = 27;
const CHUNK: usize = 1024;
static ONES: [u8; CHUNK] = [1; CHUNK];

#[derive(Default)]
pub(super) struct DynamicBypass {
    v4: Vec<[u8; 4]>,
    v6: Vec<[u8; 16]>,
    single_update: bool,
    single_delete: bool,
}

impl DynamicBypass {
    pub fn update(
        &mut self, bpf: &mut Ebpf,
        add_v4: &[Ipv4Addr], add_v6: &[Ipv6Addr],
        remove_v4: &[Ipv4Addr], remove_v6: &[Ipv6Addr],
    ) -> Result<(), String> {
        for (v4, v6, delete, single) in [
            (remove_v4, remove_v6, true, &mut self.single_delete),
            (add_v4, add_v6, false, &mut self.single_update),
        ] {
            apply(bpf, "DYNAMIC_BYPASS_DST_IPS", v4, Ipv4Addr::octets,
                &mut self.v4, delete, single)?;
            apply(bpf, "DYNAMIC_BYPASS_DST_IP6S", v6, Ipv6Addr::octets,
                &mut self.v6, delete, single)?;
        }
        Ok(())
    }
}

fn apply<A, K: Pod>(
    bpf: &mut Ebpf, name: &str, addresses: &[A], key: fn(&A) -> K,
    keys: &mut Vec<K>, delete: bool, single: &mut bool,
) -> Result<(), String> {
    if addresses.is_empty() { return Ok(()); }
    let map = bpf.map_mut(name).ok_or_else(|| format!("missing map {name}"))?;
    let Map::LruHashMap(data) = map else { return Err(format!("expected LRU map {name}")); };
    let fd = data.fd().as_fd().as_raw_fd();
    // Aya validates both key and value sizes before any raw batch operation.
    let mut map = HashMap::<_, K, u8>::try_from(map)
        .map_err(|e| format!("incompatible {name}: {e}"))?;
    for chunk in addresses.chunks(CHUNK) {
        if !*single {
            keys.clear();
            keys.extend(chunk.iter().map(key));
            let mut attr = BpfBatchAttr {
                map_fd: fd as u32,
                keys: keys.as_ptr() as u64,
                values: if delete { 0 } else { ONES.as_ptr() as u64 },
                count: keys.len() as u32,
                ..BpfBatchAttr::default()
            };
            let cmd = if delete { DELETE } else { UPDATE };
            // The map and both initialized buffers outlive the synchronous call.
            // Explicit octets avoid relying on the layout of std IP addresses.
            match unsafe { bpf_batch_syscall(cmd, &mut attr) } {
                Ok(()) if attr.count as usize == keys.len() => continue,
                // A missing key can stop a batch before later keys. Replay
                // idempotently, including the already completed prefix.
                Ok(()) => {}
                Err(e) if delete && e == libc::ENOENT as i64 => {}
                Err(e) if matches!(e as i32, libc::EINVAL | libc::EOPNOTSUPP
                    | libc::EPERM | libc::ENOSYS) => *single = true,
                Err(e) => return Err(format!("{name} batch command {cmd}: errno={e}")),
            }
        }
        for address in chunk {
            let k = key(address);
            let result = if delete { map.remove(&k) } else { map.insert(&k, &1, 0) };
            match result {
                Ok(()) => {}
                Err(MapError::KeyNotFound) if delete => {}
                Err(MapError::SyscallError(e))
                    if delete && e.io_error.raw_os_error() == Some(libc::ENOENT) => {}
                Err(e) => return Err(format!("failed to update {name}: {e}")),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::EMBEDDED_BPF_OBJECT;
    use aya::EbpfLoader;

    #[test]
    #[ignore = "requires root and freshly built BPF bytecode"]
    fn missing_keys_do_not_interrupt_dual_stack_deletions() {
        let mut bpf = EbpfLoader::new().load(EMBEDDED_BPF_OBJECT).unwrap();
        let v4 = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
        let v6 = v4.map(|ip| ip.to_ipv6_mapped());
        for single in [false, true] {
            let mut dynamic = DynamicBypass { single_delete: single, single_update: single,
                ..DynamicBypass::default() };
            dynamic.update(&mut bpf, &v4[1..], &v6[1..], &[], &[]).unwrap();
            for present in [true, false] {
                if !present { dynamic.update(&mut bpf, &[], &[], &v4, &v6).unwrap(); }
                let map4 = HashMap::<_, [u8; 4], u8>::try_from(
                    bpf.map("DYNAMIC_BYPASS_DST_IPS").unwrap()).unwrap();
                let map6 = HashMap::<_, [u8; 16], u8>::try_from(
                    bpf.map("DYNAMIC_BYPASS_DST_IP6S").unwrap()).unwrap();
                assert_eq!(map4.get(&v4[1].octets(), 0).is_ok(), present);
                assert_eq!(map6.get(&v6[1].octets(), 0).is_ok(), present);
            }
        }
    }
}
