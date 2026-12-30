#[cfg(any(target_os = "linux", test))]
mod auto_redirect;
#[cfg(any(target_os = "android", test))]
mod mobile;
#[cfg(any(target_os = "android", target_os = "linux", all(test, unix)))]
mod icmp;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod prefixes;
mod datagram;
pub(crate) use datagram::{TunDatagram, submit_udp_replies};
mod device_io;
mod device_loop;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(any(target_os = "macos", target_os = "android")))]
mod routes;
pub mod runner;
pub use runner::TunRunner;
mod stream;
mod packet_queue;
mod pipeline;
mod packet;
mod tcp;

#[cfg(test)]
mod tests;
