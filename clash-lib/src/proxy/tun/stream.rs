use crate::app::dns::framing::{read_message_length, write_length_prefixed};
use crate::app::dns::query::IngressProfile;
use bytes::Bytes;
use ipnet::IpNet;
use crate::config::internal::config::DnsHijack;
use crate::proxy::AnyStream;
use std::{io::ErrorKind, net::SocketAddr, sync::Arc};
use tokio::io::AsyncReadExt;

use tracing::debug;

use crate::{
    app::{
        dispatcher::Dispatcher,
        dns::{ThreadSafeDNSResolver, exchange_with_resolver},
        net::get_default_outbound_interface,
    },
    proxy::ProxyStream,
    session::{Network, Session, Type},
};

pub(super) struct TcpContext {
    pub dispatcher: Arc<Dispatcher>,
    pub resolver: ThreadSafeDNSResolver,
    pub so_mark: Option<u32>,
    pub dns_hijack: DnsHijack,
    pub strict_route: bool,
    pub exclude_routes: Arc<Vec<IpNet>>,
}

pub(super) async fn handle_inbound_stream<S: ProxyStream + Sync + Into<AnyStream> + 'static>(
    stream: S, source: SocketAddr, destination: SocketAddr, context: Arc<TcpContext>,
) {
    let remote_ip = destination.ip();
    if context.strict_route && context.exclude_routes.iter().any(|net| net.contains(&remote_ip)) {
        debug!(
            "strict-route: rejecting tun TCP stream to excluded subnet: {}",
            destination
        );
        return;
    }

    if context.dns_hijack.is_hijacked(Network::Tcp, &destination) {
        handle_tcp_dns_hijack(stream, source, destination, context.resolver.clone()).await;
        return;
    }

    let sess = Session {
        network: Network::Tcp,
        typ: Type::Tun,
        source,
        destination: destination.into(),
        iface: get_default_outbound_interface().inspect(|x| {
            debug!(
                "selecting outbound interface: {:?} for tun TCP connection",
                x
            );
        }),
        so_mark: context.so_mark,
        ..Default::default()
    };

    debug!("new tun TCP session assigned: {}", sess);
    context.dispatcher
        .dispatch_stream(sess, AnyStream::new(stream))
        .await;
}

pub(super) async fn handle_inbound_netstack_stream(
    stream: clash_netstack::TcpStream, context: Arc<TcpContext>,
) {
    let source = stream.local_addr();
    let destination = stream.remote_addr();
    handle_inbound_stream(stream, source, destination, context).await;
}

async fn handle_tcp_dns_hijack<S: ProxyStream + 'static>(
    mut stream: S,
    local: SocketAddr,
    remote: SocketAddr,
    resolver: ThreadSafeDNSResolver,
) {
    debug!("hijacking TCP DNS request from {} to {}", local, remote);

    loop {
        let msg_len = match read_message_length(&mut stream).await {
            Ok(length) => length,
            Err(e) => {
                if e.kind() != ErrorKind::UnexpectedEof {
                    debug!("error reading TCP DNS length prefix: {}", e);
                }
                break;
            }
        };
        let mut msg_buf = vec![0u8; msg_len];
        if let Err(e) = stream.read_exact(&mut msg_buf).await {
            debug!("error reading TCP DNS message body: {}", e);
            break;
        }

        match exchange_with_resolver(
            &resolver, Bytes::from(msg_buf), IngressProfile::Tcp, Some(local.ip()),
        ).await {
            Ok(resp_bytes) => {
                if let Err(e) = write_length_prefixed(&mut stream, &resp_bytes).await {
                    debug!("failed to write TCP DNS response: {}", e);
                    break;
                }
            }
            Err(e) => {
                debug!("failed to exchange TCP DNS message: {}", e);
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::{io::duplex, time::timeout};

    use super::*;
    use crate::app::dns::{
        MockClashResolver,
        framing::read_length_prefixed,
        query::{DnsName, QType, build_dns_query_wire_with_id},
        response::{build_dns_nodata, build_dns_refused},
    };

    #[tokio::test]
    async fn tcp_dns_hijack_answers_empty_frame_and_reads_next_query() {
        let deadline = Duration::from_secs(1);
        let local: SocketAddr = "192.0.2.1:23456".parse().unwrap();
        let remote = "192.0.2.53:53".parse().unwrap();
        let mut resolver = MockClashResolver::new();
        resolver.expect_exchange().once()
            .withf(move |_, source| *source == Some(local.ip()))
            .returning(|query, _| Ok(build_dns_nodata(query.wire())));
        let (mut client, server) = duplex(1024);
        let task = tokio::spawn(handle_tcp_dns_hijack(
            server, local, remote, Arc::new(resolver),
        ));

        let name = DnsName::from_domain("example.test").unwrap();
        let query = build_dns_query_wire_with_id(0x1234, &name, QType::A);
        write_length_prefixed(&mut client, &[]).await.unwrap();
        write_length_prefixed(&mut client, &query).await.unwrap();
        assert_eq!(
            read_length_prefixed(&mut client, deadline).await.unwrap(),
            build_dns_refused(&[]),
        );
        assert_eq!(
            read_length_prefixed(&mut client, deadline).await.unwrap(),
            build_dns_nodata(&query),
        );
        drop(client);
        timeout(deadline, task).await.unwrap().unwrap();
    }
}
