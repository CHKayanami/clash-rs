use std::sync::Arc;

use crate::{
    config::internal::proxy::OutboundProxyProtocol,
    proxy::{OutboundNode, OutboundType, converters},
};

fn handler(protocol: &str, enabled: bool, only_tcp: bool) -> OutboundNode {
    build_handler(protocol, enabled, only_tcp, "udp: false")
}

fn build_handler(
    protocol: &str,
    enabled: bool,
    only_tcp: bool,
    options: &str,
) -> OutboundNode {
    let yaml = format!("type: {protocol}
name: mux-udp-test
server: 127.0.0.1
port: 9
uuid: 00000000-0000-0000-0000-000000000000
password: test-only-password
cipher: aes-128-gcm
alterId: 0
{options}
smux:
  enabled: {enabled}
  only-tcp: {only_tcp}
");
    match yaml_serde::from_str::<OutboundProxyProtocol>(&yaml).unwrap() {
        OutboundProxyProtocol::Vless(config) =>
            OutboundNode::protocol(Arc::new(converters::vless::build_handler(&config, None).unwrap())),
        OutboundProxyProtocol::Vmess(config) =>
            OutboundNode::protocol(Arc::new(converters::vmess::build_handler(&config, None).unwrap())),
        OutboundProxyProtocol::Trojan(config) =>
            OutboundNode::protocol(Arc::new(converters::trojan::build_handler(&config, None).unwrap())),
        #[cfg(feature = "shadowsocks")]
        OutboundProxyProtocol::Ss(config) =>
            OutboundNode::protocol(Arc::new(converters::shadowsocks::build_handler(&config, None).unwrap())),
        _ => panic!("unexpected outbound protocol"),
    }
}

#[tokio::test]
async fn udp_capability_respects_mux_enable_and_only_tcp() {
    crate::tests::initialize();
    for protocol in ["vless", "vmess", "trojan", #[cfg(feature = "shadowsocks")] "ss"] {
        // Mux can carry UDP even when the original transport has UDP disabled.
        assert!(handler(protocol, true, false).support_udp().await);
        assert!(!handler(protocol, true, true).support_udp().await);
        assert!(!handler(protocol, false, false).support_udp().await);
    }
}

#[tokio::test]
async fn outbound_handlers_forward_keep_idle_without_error() {
    crate::tests::initialize();
    for protocol in ["vless", "vmess", "trojan", #[cfg(feature = "shadowsocks")] "ss"] {
        let node = handler(protocol, true, false);
        node.set_keep_idle(false);
        node.close_idle_connections();
        node.set_keep_idle(true);
    }
}

#[cfg(feature = "shadowsocks")]
#[tokio::test]
async fn shadowsocks_uot_preserves_udp_with_tcp_only_mux() {
    crate::tests::initialize();
    for enabled in [false, true] {
        let node = build_handler("ss", enabled, true, "udp: false\nudp-over-tcp: true");
        assert!(node.support_udp().await);
    }
}

#[tokio::test]
async fn native_udp_and_protocol_metadata_survive_mux_configuration() {
    crate::tests::initialize();
    for (protocol, expected) in [
        ("vless", OutboundType::Vless),
        ("vmess", OutboundType::Vmess),
        ("trojan", OutboundType::Trojan),
        #[cfg(feature = "shadowsocks")]
        ("ss", OutboundType::Shadowsocks),
    ] {
        let node = build_handler(protocol, true, true, "udp: true");
        assert_eq!(node.name(), "mux-udp-test");
        assert_eq!(node.proto(), expected);
        assert!(node.support_udp().await);
    }
}
