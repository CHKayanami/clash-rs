mod datagram;
mod stream;

pub(crate) use datagram::Socks5UDPCodec;
#[cfg(test)]
pub(crate) use datagram::InboundUdp;
pub(crate) use stream::handle_tcp;
