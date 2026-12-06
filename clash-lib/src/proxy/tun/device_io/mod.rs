//! Device batches retain IP packet boundaries. Native Linux offload frames carry
//! explicit segmentation metadata through protocol processing and device I/O.
mod combined;
pub(super) mod frame;
#[cfg(any(target_os = "linux", test))]
mod offload;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "linux", target_os = "macos", test))]
mod receive_pool;
pub(super) use combined::DeviceIo;
use std::{collections::VecDeque, io};
#[cfg(target_os = "linux")]
use std::task::{Context, Poll};
#[cfg(any(target_os = "macos", target_os = "android"))]
use std::io::IoSlice;
#[cfg(not(target_os = "linux"))]
use bytes::BytesMut;
#[cfg(test)]
use bytes::Bytes;
use tun_rs::AsyncDevice;
use clash_netstack::Packet;
#[cfg(not(target_os = "linux"))]
use frame::Frame;
#[cfg(target_os = "macos")]
use std::env::{self, VarError};
use tracing::debug;
#[cfg(target_os = "macos")]
use darwin::{Reader as DarwinReader, Writer as DarwinWriter};
#[cfg(target_os = "macos")]
mod darwin;

pub(super) const DEVICE_BATCH: usize = 32;

pub(super) fn recoverable_write_error(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        | io::ErrorKind::InvalidInput) || error.raw_os_error() == Some(libc::ENOBUFS)
}

#[cfg(target_os = "macos")]
fn parse_native_io(value: &str) -> io::Result<bool> {
    match value {
        "0" | "false" => Ok(false),
        "1" | "true" => Ok(true),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput,
            "CLASH_RS_MACOS_TUN_NATIVE_IO must be 0, 1, false or true")),
    }
}

#[cfg(target_os = "macos")]
fn native_io_enabled() -> io::Result<bool> {
    match env::var("CLASH_RS_MACOS_TUN_NATIVE_IO") {
        Ok(value) => parse_native_io(&value),
        Err(VarError::NotPresent) => Ok(true),
        Err(error) => Err(io::Error::new(io::ErrorKind::InvalidInput, error)),
    }
}

pub(super) fn split(device: &AsyncDevice, frame_size: usize, native_batch: bool)
    -> io::Result<(Reader, Writer)> {
    #[cfg(target_os = "macos")]
    let native_io = native_io_enabled()?;
    #[cfg(not(target_os = "macos"))]
    let native_io = true;
    let reader = Reader::new(device, frame_size, native_io)?;
    let writer = Writer::new(&reader, native_batch)?;
    Ok((reader, writer))
}

pub(super) struct Reader {
    #[cfg(target_os = "linux")]
    mtu: usize,
    #[cfg(target_os = "macos")]
    darwin: Option<DarwinReader>,
    #[cfg(not(target_os = "linux"))]
    original: Vec<u8>,
    #[cfg(target_os = "linux")]
    pending_error: Option<io::Error>,
    #[cfg(target_os = "linux")]
    pool: receive_pool::Pool,
    #[cfg(target_os = "linux")]
    scratch: Option<receive_pool::Buffer>,
    #[cfg(target_os = "linux")]
    frame_capacity: usize,
}

impl Reader {
    pub(super) fn new(device: &AsyncDevice, frame_size: usize, native_io: bool) -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        if frame_size == 0 || frame_size > 65535 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN frame capacity"));
        }
        #[cfg(target_os = "linux")]
        { let _ = native_io; Ok(Self::new_native(frame_size, device.tcp_gso() || device.udp_gso())) }
        #[cfg(not(target_os = "linux"))]
        {
            #[cfg(not(target_os = "macos"))]
            let _ = (frame_size, native_io);
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let _ = device;
            Ok(Self {
                #[cfg(target_os = "macos")]
                darwin: native_io.then(|| DarwinReader::new(device, frame_size)).transpose()?,
                #[cfg(target_os = "macos")]
                original: if native_io { Vec::new() } else { vec![0; frame_size + 1] },
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                original: vec![0; 65535 + 80],
            })
        }
    }

    #[cfg(target_os = "linux")]
    fn new_native(frame_size: usize, offload: bool) -> Self {
        let frame_capacity = if offload { 65535 + 80 } else { frame_size + 1 };
        Self { mtu: frame_size, pending_error: None,
            pool: receive_pool::Pool::new(frame_capacity + 64 * 1024),
            scratch: None, frame_capacity }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn poll_recv(&mut self, cx: &mut Context<'_>, device: &AsyncDevice, packets: &mut VecDeque<Packet>) -> Poll<io::Result<usize>> {
        self.poll_recv_native(cx, device, packets, device.tcp_gso() || device.udp_gso())
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) async fn recv(&mut self, device: &AsyncDevice, packets: &mut VecDeque<Packet>) -> io::Result<usize> {
        #[cfg(target_os = "macos")]
        if let Some(reader) = &mut self.darwin {
            return reader.recv(packets).await;
        } else {
            loop {
                let count = device.recv(&mut self.original).await?;
                if count == 0 { break; }
                if count >= self.original.len() {
                    debug!(size = count, "dropping oversized TUN packet");
                    continue;
                }
                packets.push_back(Packet::from(BytesMut::from(&self.original[..count])));
                break;
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let count = device.recv(&mut self.original).await?;
            if count > 0 { packets.push_back(Packet::from(BytesMut::from(&self.original[..count]))); }
        }
        Ok(packets.len())
    }
}

pub(super) struct Writer {
    #[cfg(target_os = "linux")]
    mtu: usize,
    #[cfg(target_os = "macos")]
    darwin: Option<DarwinWriter>,
}

impl Writer {
    fn new(reader: &Reader, native_batch: bool) -> io::Result<Self> {
        #[cfg(not(target_os = "macos"))]
        let _ = (reader, native_batch);
        Ok(Self {
            #[cfg(target_os = "linux")]
            mtu: reader.mtu,
            #[cfg(target_os = "macos")]
            darwin: if native_batch {
                reader.darwin.as_ref().map(DarwinReader::writer).transpose()?
            } else { None },
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) async fn send<P: Frame>(&mut self, device: &AsyncDevice, packets: &[P]) -> io::Result<()> {
        assert!(packets.len() <= DEVICE_BATCH);
        #[cfg(target_os = "macos")]
        if let Some(writer) = &mut self.darwin {
            return writer.send(packets).await;
        }
        // NetworkExtension utun descriptors may use a bounded netif input queue.
        send_plain(device, packets).await
    }

}

// Validate before entering tun-rs: its platform-specific validation may reject
// an entire offload batch or report InvalidData as a device failure.
fn valid_packet(packet: &[u8]) -> bool {
    if matches!(packet.first().map(|byte| byte >> 4), Some(4 | 6)) { return true; }
    debug!(size = packet.len(), "dropping TUN packet with invalid IP version");
    false
}

#[cfg(not(target_os = "linux"))]
async fn send_plain<P: Frame>(device: &AsyncDevice, packets: &[P]) -> io::Result<()> {
    let mut error = None;
    for packet in packets {
        let (header, payload) = packet.slices();
        if !valid_packet(header) { continue; }
        if packet.udp_partial() || packet.udp_segmentation().is_some() {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "UDP frame requires TUN offload"));
        }
        let (result, expected) = if let Some(payload) = payload {
            #[cfg(any(target_os = "macos", target_os = "android"))]
            let result = device.send_vectored(&[IoSlice::new(header), IoSlice::new(payload)]).await;
            #[cfg(not(any(target_os = "macos", target_os = "android")))]
            let result = {
                let mut bytes = BytesMut::with_capacity(header.len() + payload.len());
                bytes.extend_from_slice(header);
                bytes.extend_from_slice(payload);
                device.send(&bytes).await
            };
            (result, header.len() + payload.len())
        } else {
            (device.send(header).await, header.len())
        };
        match result {
            Ok(count) if count == expected => {},
            Ok(_) => return Err(io::Error::new(io::ErrorKind::WriteZero, "partial TUN packet write")),
            Err(err) if matches!(err.kind(), io::ErrorKind::InvalidInput
                | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => { error.get_or_insert(err); },
            Err(err) => return Err(err),
        }
    }
    error.map_or(Ok(()), Err)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "tests_linux.rs"]
mod tests;

#[cfg(all(test, target_os = "macos"))]
#[path = "tests_macos.rs"]
mod macos_tests;
