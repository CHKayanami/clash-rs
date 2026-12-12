use crate::{
    config::internal::proxy::OutboundTailscale,
    proxy::tailscale::{Handler, HandlerOptions},
};

impl TryFrom<OutboundTailscale> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundTailscale) -> Result<Self, Self::Error> {
        let state_dir = (!value.ephemeral).then(|| value.state_path(None));
        Ok(Handler::new(HandlerOptions {
            name: value.name,
            state_dir,
            auth_key: value.auth_key,
            hostname: value.hostname,
            control_url: value.control_url,
            client_name: value.client_name,
            udp: value.udp.unwrap_or(true),
            accept_routes: value.accept_routes.unwrap_or(true),
            ip_version: value.ip_version,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::Handler;
    use crate::{
        config::internal::proxy::OutboundTailscale,
        proxy::{OutboundHandler, utils::test_utils::noop::NoopResolver},
        session::Session,
    };
    use std::{io::ErrorKind, sync::Arc};

    #[tokio::test]
    async fn tailscale_disabled_udp_rejects_before_starting_device() {
        let handler = Handler::try_from(OutboundTailscale {
            udp: Some(false),
            ..Default::default()
        }).unwrap();
        assert!(!handler.support_udp());
        let result = handler
            .connect_datagram(&Session::default(), Arc::new(NoopResolver))
            .await;
        assert_eq!(result.err().unwrap().kind(), ErrorKind::Unsupported);
    }

    #[test]
    fn tailscale_accepts_tsnet_auth_fields() {
        let result = Handler::try_from(OutboundTailscale {
            name: "ts".to_owned(),
            auth_key: Some("tskey-auth-xxxx".to_owned()),
            client_name: Some("my-app".to_owned()),
            ..Default::default()
        });

        assert!(result.unwrap().support_udp());
    }
}
