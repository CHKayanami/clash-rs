//! Initialized syscall ranges only; payload ownership stays in the caller.
use std::{cell::RefCell, io, mem::{MaybeUninit, size_of}, net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6}, num::NonZeroU16, os::fd::AsRawFd, ptr::read_unaligned};
#[cfg(target_os = "linux")]
use std::mem::size_of_val;
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::io::Interest;
use tokio::net::UdpSocket;
use super::{MAX_DATAGRAM_SIZE, MAX_GRO_PACKETS, ReceivedPacket};

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) struct RecvWorkspace {
    addresses: [libc::sockaddr_storage; MAX_GRO_PACKETS],
    iovecs: [libc::iovec; MAX_GRO_PACKETS],
    #[cfg(target_os = "linux")]
    controls: [[usize; 8]; MAX_GRO_PACKETS],
    messages: [libc::mmsghdr; MAX_GRO_PACKETS],
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Default for RecvWorkspace {
    fn default() -> Self {
        // SAFETY: all-zero bit patterns are valid for SockAddrStorage,
        // iovec, [usize; 8], and libc::mmsghdr.
        unsafe { std::mem::zeroed() }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
// SAFETY: `RecvWorkspace` is purely an owned scratch buffer for synchronous
// `recvmmsg` calls; raw pointers inside `iovec`/`mmsghdr` are freshly set per
// syscall and never reference memory across calls or awaits.
unsafe impl Send for RecvWorkspace {}

thread_local! {
    static RECV_WORKSPACE: RefCell<Box<RecvWorkspace>> = RefCell::default();
}

pub(super) fn receive<const N: usize>(socket: &UdpSocket, limit: usize, gro: bool,
    buffer: &mut [MaybeUninit<u8>], packets: &mut [Option<ReceivedPacket>; N]) -> io::Result<usize> {
    assert!(limit > 0 && limit <= N && buffer.len() >= limit * MAX_DATAGRAM_SIZE);
    #[cfg(not(target_os = "linux"))]
    let _ = gro;

    let slots = std::array::from_fn::<_, N, _>(|i|
        if i < limit { unsafe { buffer.as_mut_ptr().add(i * MAX_DATAGRAM_SIZE) } } else { std::ptr::null_mut() });
    // SAFETY: the checked contiguous buffer contains disjoint full-size slots.
    unsafe { receive_slots(socket, limit, gro, &slots, packets) }
}

/// Each submitted pointer must address a disjoint writable MAX_DATAGRAM_SIZE
/// range, live for the synchronous syscall. Only returned lengths are initialized.
pub(super) unsafe fn receive_slots<const N: usize>(socket: &UdpSocket, limit: usize, gro: bool,
    slots: &[*mut MaybeUninit<u8>; N], packets: &mut [Option<ReceivedPacket>; N]) -> io::Result<usize> {
    RECV_WORKSPACE.with_borrow_mut(|workspace| {
        // SAFETY: caller upholds the slot pointer contract; the workspace is exclusively borrowed.
        unsafe { receive_slots_with(socket, limit, gro, slots, workspace, packets) }
    })
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
/// Parse a socket address directly from a kernel-filled `sockaddr_storage` without
/// copying or zeroing the full 128-byte buffer.
///
/// # Safety
/// `storage` must contain at least `len` bytes initialized by a receive syscall
/// using the host C `sockaddr` ABI.
unsafe fn parse_sockaddr(storage: &libc::sockaddr_storage, len: libc::socklen_t) -> Option<SocketAddr> {
    let Ok(len) = usize::try_from(len) else { return None; };
    if len < size_of::<libc::sockaddr>() {
        return None;
    }
    let raw = (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr>();
    // SAFETY: `len >= size_of::<sockaddr>()` guarantees `sa_family` is initialized.
    let family = unsafe { read_unaligned(std::ptr::addr_of!((*raw).sa_family)) };
    match i32::from(family) {
        libc::AF_INET => {
            if len < size_of::<libc::sockaddr_in>() {
                return None;
            }
            // SAFETY: `len >= size_of::<sockaddr_in>()` guarantees initialized IPv4 fields.
            let addr = unsafe { read_unaligned(raw.cast::<libc::sockaddr_in>()) };
            let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            let port = u16::from_be(addr.sin_port);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            if len < size_of::<libc::sockaddr_in6>() {
                return None;
            }
            // SAFETY: `len >= size_of::<sockaddr_in6>()` guarantees initialized IPv6 fields.
            let addr = unsafe { read_unaligned(raw.cast::<libc::sockaddr_in6>()) };
            let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
            let port = u16::from_be(addr.sin6_port);
            if let Some(v4) = ip.to_ipv4_mapped() {
                Some(SocketAddr::V4(SocketAddrV4::new(v4, port)))
            } else {
                Some(SocketAddr::V6(SocketAddrV6::new(ip, port, addr.sin6_flowinfo, addr.sin6_scope_id)))
            }
        }
        _ => None,
    }
}

/// Issue a raw `recvmmsg` into caller-owned disjoint slots reusing `workspace`.
///
/// # Safety
/// Each pointer in `slots[..limit]` must address a disjoint writable `MAX_DATAGRAM_SIZE`
/// byte buffer live for the duration of the synchronous syscall.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) unsafe fn recvmmsg_raw(
    socket: &UdpSocket,
    limit: usize,
    gro: bool,
    slots: &[*mut MaybeUninit<u8>],
    workspace: &mut RecvWorkspace,
) -> io::Result<usize> {
    assert!(limit > 0 && limit <= slots.len() && limit <= MAX_GRO_PACKETS);
    for i in 0..limit {
        workspace.iovecs[i] = libc::iovec {
            // SAFETY: each slot is a disjoint, live writable range. No Rust
            // reference to uninitialized bytes is created.
            iov_base: slots[i].cast(),
            iov_len: MAX_DATAGRAM_SIZE,
        };
        let header = &mut workspace.messages[i].msg_hdr;
        header.msg_name = (&mut workspace.addresses[i] as *mut libc::sockaddr_storage).cast();
        header.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
        header.msg_iov = &mut workspace.iovecs[i];
        header.msg_iovlen = 1;
        #[cfg(target_os = "linux")]
        if gro {
            header.msg_control = workspace.controls[i].as_mut_ptr().cast();
            // musl uses socklen_t here; GNU libc uses size_t. Storage is at most 64 bytes.
            header.msg_controllen = size_of_val(&workspace.controls[i]) as _;
        } else {
            header.msg_control = std::ptr::null_mut();
            header.msg_controllen = 0;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = gro;
            header.msg_control = std::ptr::null_mut();
            header.msg_controllen = 0;
        }
        header.msg_flags = 0;
        workspace.messages[i].msg_len = 0;
    }
    socket.try_io(Interest::READABLE, || {
        loop {
            // SAFETY: message/address/iovec arrays and all payload slots
            // remain live and stable for the nonblocking syscall.
            let count = unsafe {
                libc::recvmmsg(
                    socket.as_raw_fd(),
                    workspace.messages.as_mut_ptr(),
                    limit as u32,
                    libc::MSG_DONTWAIT as _,
                    std::ptr::null_mut(),
                )
            };
            if count >= 0 {
                break Ok(count as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                break Err(err);
            }
        }
    })
}

/// Decode metadata of message `index` filled by the preceding `recvmmsg_raw`.
pub(super) fn decode_message(
    workspace: &RecvWorkspace,
    index: usize,
    gro: bool,
) -> Option<(usize, SocketAddr, Option<NonZeroU16>)> {
    let header = &workspace.messages[index].msg_hdr;
    if header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        tracing::debug!(flags = header.msg_flags, "dropping truncated UDP batch message");
        return None;
    }
    // SAFETY: `recvmmsg_raw` initialized `addresses[index]` up to `header.msg_namelen`.
    let Some(address) = (unsafe { parse_sockaddr(&workspace.addresses[index], header.msg_namelen) }) else {
        tracing::debug!("dropping UDP packet with unexpected sender address family");
        return None;
    };
    let len = (workspace.messages[index].msg_len as usize).min(MAX_DATAGRAM_SIZE);
    #[cfg(target_os = "linux")]
    let segment = if gro {
        let control_len = header.msg_controllen as usize;
        if control_len > size_of_val(&workspace.controls[index]) {
            return None;
        }
        // SAFETY: control storage is initialized and kernel length
        // is bounded above. No pointer escapes this synchronous call.
        let data = unsafe {
            std::slice::from_raw_parts(workspace.controls[index].as_ptr().cast::<u8>(), control_len)
        };
        match super::super::offload::gro_size(data) {
            Ok(size) => size,
            Err(error) => {
                tracing::debug!("dropping malformed UDP GRO control: {error}");
                return None;
            }
        }
    } else {
        None
    };
    #[cfg(target_os = "android")]
    let segment = {
        let _ = gro;
        None
    };
    Some((len, address, segment))
}

/// Variant of `receive_slots` reusing a caller-owned `RecvWorkspace` across calls.
pub(super) unsafe fn receive_slots_with<const N: usize>(
    socket: &UdpSocket,
    limit: usize,
    gro: bool,
    slots: &[*mut MaybeUninit<u8>; N],
    workspace: &mut RecvWorkspace,
    packets: &mut [Option<ReceivedPacket>; N],
) -> io::Result<usize> {
    assert!(limit > 0 && limit <= N && limit <= MAX_GRO_PACKETS);
    // SAFETY: caller upholds slot pointer contract across the syscall.
    let count = unsafe { recvmmsg_raw(socket, limit, gro, &slots[..limit], workspace) }?;
    for i in 0..count {
        if let Some((len, address, segment)) = decode_message(workspace, i, gro) {
            packets[i] = Some((i * MAX_DATAGRAM_SIZE, len, address, segment));
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sockaddr_handles_v4_v6_mapped_and_invalid() {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let v4_ptr = (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>();
        unsafe {
            (*v4_ptr).sin_family = libc::AF_INET as _;
            (*v4_ptr).sin_port = 5353u16.to_be();
            (*v4_ptr).sin_addr.s_addr = u32::from_be_bytes([192, 0, 2, 10]).to_be();
        }
        assert_eq!(
            unsafe { parse_sockaddr(&storage, size_of::<libc::sockaddr_in>() as _) },
            Some("192.0.2.10:5353".parse().unwrap())
        );
        assert_eq!(unsafe { parse_sockaddr(&storage, 4) }, None);

        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let v6_ptr = (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>();
        let mapped = Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 7]);
        unsafe {
            (*v6_ptr).sin6_family = libc::AF_INET6 as _;
            (*v6_ptr).sin6_port = 443u16.to_be();
            (*v6_ptr).sin6_addr.s6_addr = mapped.octets();
        }
        assert_eq!(
            unsafe { parse_sockaddr(&storage, size_of::<libc::sockaddr_in6>() as _) },
            Some("198.51.100.7:443".parse().unwrap())
        );

        let pure_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        unsafe { (*v6_ptr).sin6_addr.s6_addr = pure_v6.octets(); }
        assert_eq!(
            unsafe { parse_sockaddr(&storage, size_of::<libc::sockaddr_in6>() as _) },
            Some("[2001:db8::1]:443".parse().unwrap())
        );
        assert_eq!(
            unsafe { parse_sockaddr(&storage, (size_of::<libc::sockaddr_in6>() - 1) as _) },
            None
        );

        unsafe { (*v6_ptr).sin6_family = libc::AF_UNIX as _; }
        assert_eq!(
            unsafe { parse_sockaddr(&storage, size_of::<libc::sockaddr_storage>() as _) },
            None
        );
    }
}
