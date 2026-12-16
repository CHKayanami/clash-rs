pub(crate) mod socket;

mod segments;
pub use segments::{split_udp_packet, UdpPayloadSegments};
