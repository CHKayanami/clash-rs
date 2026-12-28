use std::{
    borrow::Cow, collections::HashMap, io, pin::Pin, sync::Arc, time::Duration,
};

use erased_serde::Serialize as ErasedSerialize;

mod auth;
mod connector;
use connector::Client;
use russh::{
    ChannelStream, Preferred,
    client::{self, Handle, Msg},
    kex::*,
    keys::Algorithm,
};
use tokio::io::{AsyncRead, AsyncWrite};
use totp_rs::Totp;

use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::errors::new_io_error,
    impl_default_connector,
    proxy::{
        AnyOutboundDatagram, AnyStream, DialWithConnector,
        HandlerCommonOptions, OutboundHandler, OutboundType,
        PlainProxyAPIResponse, ProxyStream,
        utils::RemoteConnector,
    },
    session::Session,
};

/// Wrapper for `ChannelStream` for `Debug` trait
pub struct ChannelStreamWrapper {
    inner: ChannelStream<Msg>,
}

impl ProxyStream for ChannelStreamWrapper {}

impl std::fmt::Debug for ChannelStreamWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelStreamWrapper").finish()
    }
}

impl AsyncRead for ChannelStreamWrapper {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChannelStreamWrapper {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, io::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), io::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), io::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
#[derive(Debug)]
pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub username: String,
    /// try public key first, then password
    pub password: Option<String>,
    /// TOTP secret, support full config and Rfc6238
    pub totp: Option<Totp>,
    /// key content or path
    /// if contains "PRIVATE KEY", it's raw content, otherwise it's a file path
    /// if so, it can start with "~" to represent home directory,
    pub private_key: Option<String>,
    /// password to protect private key file when `private_key` is a file path
    pub private_key_passphrase: Option<String>,
    /// if empty, will not verify host key
    pub host_key: Option<Vec<String>>,
    /// supported host key algorithms:
    ///   * `ssh-ed25519`
    ///   * `rsa-sha2-256`
    ///   * `rsa-sha2-512`
    ///   * `ssh-rsa` ✨
    ///   * `ecdsa-sha2-nistp256` ✨
    ///   * `ecdsa-sha2-nistp384` ✨
    ///   * `ecdsa-sha2-nistp521` ✨
    pub host_key_algorithms: Option<Vec<Algorithm>>,
}

#[derive(Debug)]
pub struct Handler {
    opts: HandlerOptions,

    connector: Option<Arc<RemoteConnector>>,
}

impl_default_connector!(Handler);

impl Handler {
    pub fn new(opts: HandlerOptions, connector: Option<Arc<RemoteConnector>>) -> Self {
        Self { opts, connector }
    }
}

/// default values defined in golang's crypto/ssh (used by mihomo)
/// https://github.com/golang/crypto/blob/9290511cd23ab9813a307b7f2615325e3ca98902/ssh/common.go#L65
const KEX_ALGORITHMS: &[Name] = &[
    CURVE25519,
    CURVE25519_PRE_RFC_8731,
    DH_GEX_SHA1,
    DH_GEX_SHA256,
    DH_G14_SHA1,
    DH_G14_SHA256,
    ECDH_SHA2_NISTP256,
    ECDH_SHA2_NISTP384,
    ECDH_SHA2_NISTP521,
    NONE,
    EXTENSION_SUPPORT_AS_CLIENT,
];

impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Ssh
    }

    fn support_udp(&self) -> bool {
        false
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyStream> {
        if self.connector.is_none() && self.opts.common_opts.connector.is_some() {
            return Err(io::Error::other("ssh dialer-proxy connector is unavailable"));
        }
        let connector = RemoteConnector::resolve_or_direct(self.connector.as_ref(), self);
        // key exchange algorithms
        let kex = Cow::Borrowed(KEX_ALGORITHMS);
        // host key algorithms
        let key = match self.opts.host_key_algorithms.clone() {
            Some(host_key_algorithms) => Cow::Owned(host_key_algorithms),
            None => Default::default(),
        };
        // TODO: make inactivity_timeout configurable
        let config = client::Config {
            inactivity_timeout: Some(Duration::from_secs(5)),
            preferred: Preferred {
                kex,
                key,
                ..Default::default()
            },
            ..<_>::default()
        };

        let config = Arc::new(config);

        let server_public_key = self.opts.host_key.as_ref().map(|x| {
            x.iter()
                .filter_map(|x| {
                    russh::keys::ssh_key::PublicKey::from_openssh(x).ok()
                })
                .collect::<Vec<_>>()
        });
        let sh = connector::Client { server_public_key };

        let stream = connector.connect_stream(
            resolver, &self.opts.server, self.opts.port,
            self.opts.common_opts.tfo, sess.iface.as_ref(),
            #[cfg(target_os = "linux")]
            sess.so_mark,
        ).await?;
        let mut session = client::connect_stream(config, stream, sh)
            .await.map_err(io::Error::other)?;

        auth0(&mut session, &self.opts).await?;

        let dst = sess.destination.clone();
        let channel = session
            .channel_open_direct_tcpip(
                dst.host(),
                sess.destination.port() as _,
                "0.0.0.0",
                0,
            )
            .await
            .map_err(io::Error::other)?;
        let s = AnyStream::new(ChannelStreamWrapper {
            inner: channel.into_stream(),
        });
        sess.push_chain(self.name());
        Ok(s)
    }

    /// connect to remote target via UDP
    async fn connect_datagram(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<AnyOutboundDatagram> {
        Err(new_io_error("ssh udp is not implemented yet"))
    }

}

impl PlainProxyAPIResponse for Handler {
    async fn as_map(&self) -> HashMap<String, Box<dyn ErasedSerialize + Send>> {
        let mut m = HashMap::new();
        m.insert("server".to_owned(), Box::new(self.opts.server.clone()) as _);
        m.insert("port".to_owned(), Box::new(self.opts.port) as _);
        m.insert(
            "username".to_owned(),
            Box::new(self.opts.username.clone()) as _,
        );
        if self.opts.password.is_some() {
            m.insert("password".to_owned(), Box::new(true) as _);
        }
        if self.opts.private_key.is_some() {
            m.insert("private-key".to_owned(), Box::new(true) as _);
        }
        m
    }
}

async fn auth0(
    client: &mut Handle<Client>,
    opts: &HandlerOptions,
) -> io::Result<()> {
    let res = auth::authenticate(client, opts).await;

    match res {
        Ok(_) => Ok(()),
        Err(e) => {
            tracing::error!("ssh auth failed: {:?}", e);
            Err(new_io_error("ssh auth failed"))
        }
    }
}

#[cfg(test)]
#[path = "outbound_tests.rs"]
mod outbound_tests;

#[cfg(test)]
mod totp_tests {
    use totp_rs::{Algorithm, Secret};

    use super::Handler;
    use crate::{
        Error,
        config::internal::proxy::{OutboundSsh, Totp, TotpOption},
    };

    // Public test vector from RFC 6238, Appendix B.
    const SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn default_totp_matches_rfc6238() {
        let config = OutboundSsh {
            totp_opt: Some(TotpOption::OtpAuth(
                Secret::from(SECRET).to_base32(),
            )),
            ..Default::default()
        };
        let handler = Handler::try_from(config).unwrap();
        let totp = handler.opts.totp.unwrap();
        assert_eq!(totp.generate(59).to_string(), "287082");
    }

    #[test]
    fn configured_totp_preserves_digits_and_step() {
        let config = OutboundSsh {
            totp_opt: Some(TotpOption::Common(Totp {
                algorithm: Algorithm::SHA1,
                digits: 8,
                screw: 1,
                step: 60,
                secret: Secret::from(SECRET).to_base32(),
            })),
            ..Default::default()
        };
        let handler = Handler::try_from(config).unwrap();
        let totp = handler.opts.totp.unwrap();
        assert_eq!(totp.generate(118).to_string(), "94287082");
    }

    #[test]
    fn invalid_totp_config_is_rejected() {
        for (digits, step) in [(5, 30), (262, 30), (6, 0)] {
            let config = OutboundSsh {
                totp_opt: Some(TotpOption::Common(Totp {
                    algorithm: Algorithm::SHA1,
                    digits,
                    screw: 1,
                    step,
                    secret: Secret::from(SECRET).to_base32(),
                })),
                ..Default::default()
            };
            assert!(matches!(
                Handler::try_from(config),
                Err(Error::InvalidConfig(_))
            ));
        }
    }
}
