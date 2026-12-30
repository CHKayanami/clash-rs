use std::{io, net::SocketAddr, str, sync::Arc, time::Duration};

use bytes::BytesMut;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tracing::instrument;

use super::datagram::InboundUdp;
use crate::{
    Dispatcher,
    common::auth::ThreadSafeAuthenticator,
    proxy::{
        AnyStream,
        socks::{
            SOCKS5_VERSION,
            socks5::{auth_methods, response_code, socks_command},
        },
        utils::{ToCanonical, new_udp_socket},
    },
    session::{Network, Session, SocksAddr, Type},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

async fn authenticate(
    s: &mut TcpStream,
    auth: &ThreadSafeAuthenticator,
) -> io::Result<()> {
    let mut hdr = [0; 2];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != SOCKS5_VERSION || hdr[1] == 0 {
        return Err(io::Error::other("invalid SOCKS greeting"));
    }

    let mut methods = vec![0; hdr[1] as usize];
    s.read_exact(&mut methods).await?;
    let method = if auth.enabled() {
        auth_methods::USER_PASS
    } else {
        auth_methods::NO_AUTH
    };
    if !methods.contains(&method) {
        s.write_all(&[SOCKS5_VERSION, auth_methods::NO_METHODS]).await?;
        return Err(io::Error::other("no acceptable SOCKS auth method"));
    }
    s.write_all(&[SOCKS5_VERSION, method]).await?;
    if method == auth_methods::NO_AUTH {
        return Ok(());
    }

    // RFC 1929: version, length-prefixed username and password.
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 1 {
        s.write_all(&[1, response_code::FAILURE]).await?;
        return Err(io::Error::other("unsupported SOCKS auth version"));
    }
    let mut user = vec![0; hdr[1] as usize];
    s.read_exact(&mut user).await?;
    let mut pass = vec![0; s.read_u8().await? as usize];
    s.read_exact(&mut pass).await?;
    let valid = matches!(
        (str::from_utf8(&user), str::from_utf8(&pass)),
        (Ok(user), Ok(pass)) if auth.authenticate(user, pass)
    );
    if !valid {
        s.write_all(&[1, response_code::FAILURE]).await?;
        return Err(io::Error::other("SOCKS authentication failed"));
    }
    s.write_all(&[1, response_code::SUCCEEDED]).await
}

async fn reply(s: &mut TcpStream, status: u8, bound: SocksAddr) -> io::Result<()> {
    let mut buf = BytesMut::with_capacity(3 + bound.size());
    buf.extend_from_slice(&[SOCKS5_VERSION, status, 0]);
    bound.write_buf(&mut buf);
    s.write_all(&buf).await
}

async fn handshake(
    s: &mut TcpStream,
    src: SocketAddr,
    auth: &ThreadSafeAuthenticator,
    fw_mark: Option<u32>,
) -> io::Result<Session> {
    authenticate(s, auth).await?;
    let mut req = [0; 3];
    s.read_exact(&mut req).await?;
    if req[0] != SOCKS5_VERSION {
        return Err(io::Error::other("unsupported SOCKS version"));
    }
    let dst = SocksAddr::read_from(s).await?;
    let (network, destination) = match req[1] {
        socks_command::CONNECT => (Network::Tcp, dst),
        // UDP_ASSOCIATE describes the client, not the per-packet destination.
        socks_command::UDP_ASSOCIATE => (Network::Udp, SocksAddr::any_ipv4()),
        _ => {
            reply(s, response_code::COMMAND_NOT_SUPPORTED, SocksAddr::any_ipv4()).await?;
            return Err(io::Error::other("unsupported SOCKS command"));
        }
    };
    Ok(Session {
        network,
        typ: Type::Socks5,
        source: src,
        destination,
        so_mark: fw_mark,
        ..Default::default()
    })
}

#[instrument(skip(s, dispatcher, auth))]
pub(crate) async fn handle_tcp(
    mut s: TcpStream,
    src: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    auth: ThreadSafeAuthenticator,
    fw_mark: Option<u32>,
) -> io::Result<()> {
    let sess = timeout(HANDSHAKE_TIMEOUT, handshake(&mut s, src, &auth, fw_mark))
        .await??;
    let local = s.local_addr()?.to_canonical();
    match sess.network {
        Network::Tcp => {
            reply(&mut s, response_code::SUCCEEDED, local.into()).await?;
            dispatcher.dispatch_stream(sess, AnyStream::Tcp(s)).await;
        }
        Network::Udp => {
            let socket = new_udp_socket(
                Some(SocketAddr::new(local.ip(), 0)),
                None,
                #[cfg(target_os = "linux")]
                None,
                None,
            ).await?;
            let bound = socket.local_addr()?;
            let inbound = InboundUdp::new(socket, src.ip())?;
            // Keep the relay alive until the control connection closes.
            let _closer = dispatcher.dispatch_datagram(sess, Box::new(inbound)).await;
            reply(&mut s, response_code::SUCCEEDED, bound.into()).await?;
            let mut discard = [0; 64];
            while s.read(&mut discard).await? != 0 {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        common::auth::{PlainAuthenticator, User},
        proxy::inbound::Protocol,
    };
    use tokio::net::TcpListener;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn mixed_and_socks_preserve_session_metadata() {
        let auth: ThreadSafeAuthenticator = Arc::new(PlainAuthenticator::new(vec![]));
        for protocol in [Protocol::Mixed, Protocol::Socks5] {
            let (mut client, mut server) = pair().await;
            let src = client.local_addr().unwrap();
            client.write_all(&[5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 1, 0, 80]).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(protocol.is_socks(&server).await.unwrap());
            let sess = handshake(&mut server, src, &auth, Some(7)).await.unwrap();
            assert_eq!(sess.typ, Type::Socks5);
            assert_eq!(sess.network, Network::Tcp);
            assert_eq!(sess.source, src);
            assert_eq!(sess.so_mark, Some(7));
            assert_eq!(sess.destination, "192.0.2.1:80".parse().unwrap());
        }
        let (mut client, mut server) = pair().await;
        client.write_all(b"GET ").await.unwrap();
        assert!(!Protocol::Mixed.is_socks(&server).await.unwrap());
        assert_eq!(server.read_u8().await.unwrap(), b'G');
    }

    #[tokio::test]
    async fn auth_failures_send_status_before_close() {
        let auth: ThreadSafeAuthenticator = Arc::new(PlainAuthenticator::new(vec![
            User::new("a".into(), "b".into()),
            User::new("\u{fffd}".into(), "b".into()),
            User::new("c".into(), "\u{fffd}".into()),
        ]));
        for (request, expected) in [
            (&[5, 1, 0][..], &[5, 255][..]),
            (&[5, 1, 2, 2, 1], &[5, 2, 1, 1]),
            (&[5, 1, 2, 1, 1, 0xff, 1, b'b'], &[5, 2, 1, 1]),
            (&[5, 1, 2, 1, 1, b'c', 1, 0xff], &[5, 2, 1, 1]),
            (&[5, 1, 2, 1, 1, b'a', 1, b'c'], &[5, 2, 1, 1]),
        ] {
            let (mut client, mut server) = pair().await;
            client.write_all(request).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(authenticate(&mut server, &auth).await.is_err());
            drop(server);
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, expected);
        }
    }
}
