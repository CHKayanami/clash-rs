use std::{future::Future, io, net::{Ipv4Addr, Ipv6Addr}, thread};

use futures::stream::TryStreamExt;
use ipnet::IpNet;
use netlink_packet_route::{
    AddressFamily,
    route::{RouteMessage, RouteProtocol},
    rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage, RulePortRange},
};
use rtnetlink::{Handle, IpVersion, RouteMessageBuilder, RuleAddRequest, new_connection};
use tokio::{runtime::{Builder, Handle as RuntimeHandle, RuntimeFlavor}, task::{block_in_place, spawn_blocking}};
use tracing::warn;

use crate::{
    app::net::get_interface_by_name,
    common::errors::new_io_error,
    config::internal::{config::TunConfig, tun::{AUTO_REDIRECT_BYPASS_MARK, DEFAULT_SO_MARK}},
};

use super::super::prefixes::exclude_networks;
use super::super::auto_redirect::{AutoRedirect, INPUT_MARK as AUTO_REDIRECT_MARK};

const FIB_RULE_INVERT: RuleFlags = RuleFlags::from_bits_retain(0x02);
const MAIN_TABLE: u32 = 254;
const DEFAULT_IPROUTE2_RULE_INDEX: u32 = 9000;
// Private routing protocol number for Clash TUN routes and rules in this namespace.
const TUN_PROTOCOL: RouteProtocol = RouteProtocol::Other(242);

async fn netlink_handle() -> io::Result<Handle> {
    let (connection, handle, _) = new_connection().map_err(new_io_error)?;
    tokio::spawn(connection);
    Ok(handle)
}

fn run_netlink<F: Future<Output = io::Result<()>> + Send>(future: F) -> io::Result<()> {
    let run = |future: F| Builder::new_current_thread().enable_all().build()?.block_on(future);
    match RuntimeHandle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            block_in_place(|| handle.block_on(future))
        }
        Ok(_) => thread::scope(|scope| {
            thread::Builder::new().spawn_scoped(scope, || run(future))?.join()
                .map_err(|_| io::Error::other("TUN Netlink worker panicked"))?
        }),
        Err(_) => run(future),
    }
}

fn has_errno(error: &rtnetlink::Error, errno: i32) -> bool {
    matches!(error, rtnetlink::Error::NetlinkError(message)
        if message.code.is_some_and(|code| code.get().abs() == errno))
}

fn route_dump_request(family: AddressFamily) -> RouteMessage {
    let mut request = RouteMessage::default();
    request.header.address_family = family;
    request
}

async fn remove_tagged_routes(handle: &Handle) -> io::Result<()> {
    let mut owned = Vec::new();
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let mut dump = handle.route().get(route_dump_request(family)).execute();
        loop {
            match dump.try_next().await {
                Ok(Some(route)) if route.header.protocol == TUN_PROTOCOL => owned.push(route),
                Ok(Some(_)) => {},
                Ok(None) => break,
                Err(error) if has_errno(&error, libc::EAFNOSUPPORT) => break,
                Err(error) => return Err(new_io_error(error)),
            }
        }
    }

    let mut first_error = None;
    for route in owned {
        if let Err(error) = handle.route().del(route).execute().await
            && !has_errno(&error, libc::ENOENT) && !has_errno(&error, libc::ESRCH)
            && !has_errno(&error, libc::ENODEV)
        {
            first_error.get_or_insert_with(|| new_io_error(error));
        }
    }
    first_error.map_or(Ok(()), Err)
}

async fn recover_rules(handle: &Handle, auto_redirect: bool) -> io::Result<()> {
    let mut owned = Vec::new();
    for family in [IpVersion::V4, IpVersion::V6] {
        let mut rules = handle.rule().get(family).execute();
        loop {
            let rule = match rules.try_next().await {
                Ok(Some(rule)) => rule,
                Ok(None) => break,
                Err(error) if has_errno(&error, libc::EAFNOSUPPORT) => break,
                Err(error) => return Err(new_io_error(error)),
            };
            if rule.attributes.contains(&RuleAttribute::Protocol(TUN_PROTOCOL)) {
                owned.push(rule);
            }
        }
    }

    if auto_redirect || owned.iter().any(|rule| {
        !rule.header.flags.contains(FIB_RULE_INVERT)
            && rule.attributes.contains(&RuleAttribute::FwMark(AUTO_REDIRECT_MARK))
    }) {
        // A crashed auto-redirect may still be setting marks. Detach its nft
        // hooks before removing the routing policy that handles marked traffic.
        spawn_blocking(AutoRedirect::remove_stale_tables).await.map_err(io::Error::other)??;
    }
    for rule in owned {
        if let Err(error) = handle.rule().del(rule).execute().await
            && !has_errno(&error, libc::ENOENT) && !has_errno(&error, libc::ESRCH)
        {
            return Err(new_io_error(error));
        }
    }
    Ok(())
}

/// A managed TUN owns tagged routes in its network namespace.
#[derive(Default)]
pub(in crate::proxy::tun) struct Routes {
    cleanup_routes: bool,
    rules: Vec<RuleMessage>,
}

impl Routes {
    pub fn install(cfg: &TunConfig, name: &str) -> io::Result<Self> {
        if cfg.route_all || !cfg.routes.is_empty() {
            cfg.validate_policy().map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        }
        let mut routes = Self::default();
        run_netlink(routes.apply(cfg, name))?;
        Ok(routes)
    }

    async fn apply(&mut self, cfg: &TunConfig, name: &str) -> io::Result<()> {
        let handle = netlink_handle().await?;
        recover_rules(&handle, cfg.auto_redirect).await?;
        remove_tagged_routes(&handle).await?;
        self.cleanup_routes = true;
        if cfg.route_all || !cfg.routes.is_empty() {
            let interface = get_interface_by_name(name).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("tun interface {name} not found"))
            })?;
            self.add_policy(&handle, cfg, interface.index).await?;
        }
        Ok(())
    }

    async fn add_prefix(&mut self, handle: &Handle, index: u32, destination: &IpNet,
        table: u32) -> io::Result<()> {
        let destination = destination.trunc();
        let message = match destination {
            IpNet::V4(net) => RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(net.addr(), net.prefix_len())
                .output_interface(index).table_id(table).protocol(TUN_PROTOCOL).build(),
            IpNet::V6(net) => RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(net.addr(), net.prefix_len())
                .output_interface(index).table_id(table).protocol(TUN_PROTOCOL).build(),
        };
        handle.route().add(message).execute().await.map_err(|error| {
            io::Error::other(format!(
                "failed to add TUN route {destination} in table {table} on interface {index}: {error}"
            ))
        })
    }

    async fn add_rule(&mut self, handle: &Handle, family: AddressFamily, action: RuleAction,
        priority: u32, flags: RuleFlags, attributes: impl IntoIterator<Item = RuleAttribute>) -> io::Result<()> {
        let mut request = handle.rule().add().action(action).priority(priority);
        let message = request.message_mut();
        message.header.family = family;
        message.header.flags |= flags;
        message.attributes.extend(attributes);
        self.install_rule(request, priority).await
    }

    async fn install_rule(&mut self, mut request: RuleAddRequest, priority: u32) -> io::Result<()> {
        let message = request.message_mut();
        let family = message.header.family;
        message.attributes.push(RuleAttribute::Protocol(TUN_PROTOCOL));
        let message = message.clone();
        request.execute().await.map_err(|error| io::Error::other(format!(
            "failed to add {family:?} TUN rule at priority {priority}: {error}"
        )))?;
        self.rules.push(message);
        Ok(())
    }

    async fn lookup_main(&mut self, handle: &Handle, destination: IpNet,
        priority: u32, suppress: Option<u8>) -> io::Result<()> {
        let mut request = handle.rule().add().action(RuleAction::ToTable)
            .priority(priority).table_id(MAIN_TABLE);
        let message = request.message_mut();
        message.header.family = match destination {
            IpNet::V4(_) => AddressFamily::Inet,
            IpNet::V6(_) => AddressFamily::Inet6,
        };
        if destination.prefix_len() != 0 {
            message.header.dst_len = destination.prefix_len();
            message.attributes.push(RuleAttribute::Destination(destination.network()));
        }
        if let Some(len) = suppress {
            message.attributes.push(RuleAttribute::SuppressPrefixLen(u32::from(len)));
        }
        self.install_rule(request, priority).await
    }

    async fn add_capture_routes(&mut self, handle: &Handle, cfg: &TunConfig, index: u32, priority: u32)
        -> io::Result<&'static [AddressFamily]> {
        let table = cfg.route_table;
        // Explicit prefixes in the main table would also capture marked DIRECT
        // sockets. Keep them behind the same mark check as the default route.
        let mut ipv4 = cfg.route_all;
        let mut ipv6 = cfg.route_all && cfg.gateway_v6.is_some();
        if cfg.route_all {
            self.add_prefix(handle, index, &"0.0.0.0/0".parse().unwrap(), table).await?;
            if ipv6 {
                self.add_prefix(handle, index, &"::/0".parse().unwrap(), table).await?;
            }
        } else {
            let routes = exclude_networks(&cfg.routes, &cfg.route_exclude_address);
            if routes.is_empty() { return Ok(&[]); }
            for (destination, original_len) in routes {
                if original_len < destination.max_prefix_len() {
                    self.lookup_main(handle, destination, priority - 1, Some(original_len)).await?;
                }
                self.add_prefix(handle, index, &destination, table).await?;
                ipv4 |= destination.addr().is_ipv4();
                ipv6 |= destination.addr().is_ipv6();
            }
        }

        Ok(match (ipv4, ipv6) {
            (true, true) => &[AddressFamily::Inet, AddressFamily::Inet6],
            (true, false) => &[AddressFamily::Inet],
            (false, true) => &[AddressFamily::Inet6],
            (false, false) => &[],
        })
    }

    async fn add_policy(&mut self, handle: &Handle, cfg: &TunConfig, index: u32)
        -> io::Result<()> {
        let table = cfg.route_table;
        let priority = cfg.iproute2_rule_index.unwrap_or(DEFAULT_IPROUTE2_RULE_INDEX);
        let mask = auto_redirect_rule_mask(cfg);
        let mark = if cfg.auto_redirect { AUTO_REDIRECT_MARK }
            else { cfg.so_mark.unwrap_or(DEFAULT_SO_MARK) };
        let families = self.add_capture_routes(handle, cfg, index, priority).await?;
        if cfg.route_all && !cfg.auto_redirect {
            for net in IpNet::aggregate(&cfg.route_exclude_address) {
                if net.addr().is_ipv4() || cfg.gateway_v6.is_some() {
                    self.lookup_main(handle, net, priority - 3, None).await?;
                }
            }
        }
        for &family in families {
            let attrs = [RuleAttribute::Table(table), RuleAttribute::FwMark(mark)]
                .into_iter().chain(mask.map(RuleAttribute::FwMask));
            let flags = if mask.is_none() { FIB_RULE_INVERT } else { RuleFlags::empty() };
            self.add_rule(handle, family, RuleAction::ToTable, priority, flags, attrs).await?;
        }
        // A miss on an explicit prefix must fall through to the original routes.
        if !cfg.route_all { return Ok(()); }
        if !cfg.auto_redirect {
            for &family in families {
                self.add_rule(handle, family, RuleAction::ToTable, priority - 1, RuleFlags::empty(),
                    [RuleAttribute::Table(MAIN_TABLE), RuleAttribute::SuppressPrefixLen(0)]).await?;
            }
            if cfg.dns_hijack.is_enabled() {
                for &family in families {
                    self.add_rule(handle, family, RuleAction::ToTable, priority - 2, RuleFlags::empty(),
                        [RuleAttribute::Table(table), RuleAttribute::DestinationPortRange(
                            RulePortRange { start: 53, end: 53 })]).await?;
                }
            }
        }
        if cfg.strict_route {
            warn!("strict_route is enabled, adding blackhole rule to prevent direct route leaks");
            for &family in families {
                let attrs = mask.into_iter().flat_map(|mask|
                    [RuleAttribute::FwMark(AUTO_REDIRECT_MARK), RuleAttribute::FwMask(mask)]);
                self.add_rule(handle, family, RuleAction::Blackhole, priority + 1, RuleFlags::empty(), attrs).await?;
            }
        }
        Ok(())
    }

    pub fn close(&mut self) -> io::Result<()> {
        if self.rules.is_empty() && !self.cleanup_routes { return Ok(()); }
        run_netlink(self.remove())
    }

    async fn remove(&mut self) -> io::Result<()> {
        let handle = netlink_handle().await?;
        let mut first_error = None;
        let mut failed_rules = Vec::new();
        while let Some(rule) = self.rules.pop() {
            if let Err(error) = handle.rule().del(rule.clone()).execute().await
                && !has_errno(&error, libc::ENOENT) && !has_errno(&error, libc::ESRCH)
            {
                first_error.get_or_insert_with(|| new_io_error(error));
                failed_rules.push(rule);
            }
        }
        self.rules.extend(failed_rules.into_iter().rev());
        if self.cleanup_routes {
            match remove_tagged_routes(&handle).await {
                Ok(()) => self.cleanup_routes = false,
                Err(error) => { first_error.get_or_insert(error); }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    pub fn leave_installed(&mut self) {
        self.rules.clear();
        self.cleanup_routes = false;
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            warn!("failed to clean up Linux TUN routes: {error}");
        }
    }
}

// Match only the bits used by active redirect marks in Linux policy routing.
fn auto_redirect_rule_mask(cfg: &TunConfig) -> Option<u32> {
    cfg.auto_redirect.then(|| AUTO_REDIRECT_MARK | AUTO_REDIRECT_BYPASS_MARK
        | cfg.so_mark.unwrap_or(DEFAULT_SO_MARK))
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn auto_redirect_routing_mask_combines_active_marks() {
        let mut cfg = TunConfig { auto_redirect: true, ..Default::default() };
        assert_eq!(auto_redirect_rule_mask(&cfg), Some(0x167));
        cfg.so_mark = Some(0x80000);
        assert_eq!(auto_redirect_rule_mask(&cfg), Some(0x80167));
        cfg.auto_redirect = false;
        assert_eq!(auto_redirect_rule_mask(&cfg), None);
    }

    fn ip(args: &[&str]) -> String {
        let output = Command::new("ip").args(args).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    }

    // Must run in a fresh user/network namespace, separate from the host routes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "requires an isolated network namespace"]
    async fn auto_redirect_policy_routing_and_cleanup() {
        ip(&["link", "set", "lo", "up"]);
        ip(&["link", "add", "tun-test", "type", "dummy"]);
        ip(&["addr", "add", "198.18.0.1/30", "dev", "tun-test"]);
        ip(&["link", "set", "tun-test", "up"]);
        ip(&["route", "add", "default", "dev", "lo"]);
        let cfg = TunConfig { enable: true, auto_redirect: true, route_all: true,
            strict_route: true, device_id: "tun-test".into(), route_table: 2022,
            ..Default::default() };
        let mut routes = Routes::install(&cfg, "tun-test").unwrap();
        assert!(ip(&["route", "get", "203.0.113.1", "mark", "0x163"])
            .contains("dev tun-test"));
        assert!(ip(&["route", "get", "203.0.113.1", "mark", "0x80000163"])
            .contains("dev tun-test"));
        assert!(ip(&["route", "get", "203.0.113.1", "mark", "0x164"])
            .contains("dev lo"));
        assert!(ip(&["rule", "show"]).contains("0x163/0x167"));
        assert!(ip(&["route", "get", "203.0.113.1"]).contains("dev lo"));
        routes.close().unwrap();
        assert!(!ip(&["rule", "show"]).contains("9000:"));
        assert!(!ip(&["rule", "show"]).contains("9001:"));
        assert!(ip(&["route", "show", "table", "2022"]).is_empty());
    }

    fn setup_wan() {
        ip(&["link", "add", "tun-test", "type", "dummy"]);
        ip(&["link", "set", "tun-test", "up"]);
        ip(&["addr", "add", "198.18.0.1/30", "dev", "tun-test"]);
        ip(&["link", "add", "br-lan", "type", "dummy"]);
        ip(&["link", "set", "br-lan", "up"]);
        ip(&["addr", "add", "10.1.2.1/24", "dev", "br-lan"]);
        ip(&["route", "add", "default", "via", "10.1.2.254"]);
    }

    #[tokio::test]
    #[ignore = "requires an isolated network namespace"]
    async fn full_capture_exclusions_follow_main_without_modifying_it() {
        setup_wan();
        let main = ip(&["route", "show"]);
        let cfg = TunConfig {
            enable: true, route_all: true, strict_route: true,
            route_exclude_address: ["10.1.2.0/24", "10.1.2.1/24", "203.0.113.1/24",
                "203.0.113.0/24"].map(|s| s.parse().unwrap()).to_vec(),
            ..Default::default()
        };
        let mut routes = Routes::install(&cfg, "tun-test").unwrap();
        assert_eq!(ip(&["route", "show"]), main);
        assert!(ip(&["route", "get", "10.1.2.3"]).contains("dev br-lan"));
        assert!(ip(&["route", "get", "203.0.113.5"]).contains("via 10.1.2.254"));
        assert!(ip(&["route", "get", "192.0.2.1"]).contains("dev tun-test"));
        assert_eq!(ip(&["rule", "show"]).matches("8997:").count(), 2);
        routes.close().unwrap();
        assert!(!ip(&["rule", "show"]).contains("8997:"));
        assert_eq!(ip(&["route", "show"]), main);
    }

    #[tokio::test]
    #[ignore = "requires an isolated network namespace"]
    async fn explicit_routes_respect_more_specific_main_routes() {
        setup_wan();
        ip(&["route", "add", "192.0.2.0/24", "via", "10.1.2.254"]);
        let mut cfg = TunConfig {
            enable: true,
            routes: ["10.0.0.1/8", "10.2.0.1/8", "192.0.2.7/32"]
                .map(|s| s.parse().unwrap()).to_vec(),
            ..Default::default()
        };
        let mut routes = Routes::install(&cfg, "tun-test").unwrap();
        assert!(ip(&["route", "get", "10.1.2.3"]).contains("dev br-lan"));
        assert!(ip(&["route", "get", "10.2.0.1"]).contains("dev tun-test"));
        assert!(ip(&["route", "get", "192.0.2.7"]).contains("dev tun-test"));
        routes.close().unwrap();
        cfg.routes = vec!["0.0.0.0/0".parse().unwrap()];
        cfg.route_exclude_address = vec!["10.1.2.5/32".parse().unwrap()];
        let mut routes = Routes::install(&cfg, "tun-test").unwrap();
        assert!(ip(&["route", "get", "10.1.2.6"]).contains("dev br-lan"));
        assert!(ip(&["route", "get", "203.0.113.1"]).contains("dev tun-test"));
        routes.close().unwrap();
    }

    #[tokio::test]
    #[ignore = "requires an isolated network namespace"]
    async fn excluded_prefixes_leave_later_policy_rules_in_control() {
        setup_wan();
        ip(&["link", "add", "vpn-test", "type", "dummy"]);
        ip(&["link", "set", "vpn-test", "up"]);
        ip(&["addr", "add", "192.0.2.1/24", "dev", "vpn-test"]);
        ip(&["route", "add", "default", "dev", "vpn-test", "table", "2222"]);
        ip(&["rule", "add", "pref", "10000", "lookup", "2222"]);
        let before = ip(&["rule", "show"]);
        let mut cfg = TunConfig {
            enable: true,
            routes: vec!["10.0.0.0/8".parse().unwrap()],
            route_exclude_address: vec!["10.0.0.0/8".parse().unwrap()],
            ..Default::default()
        };
        let mut routes = Routes::install(&cfg, "tun-test").unwrap();
        assert_eq!(ip(&["rule", "show"]), before);
        assert!(ip(&["route", "get", "10.1.2.3"]).contains("dev vpn-test"));
        routes.close().unwrap();

        cfg.routes.push("203.0.113.0/24".parse().unwrap());
        let mut routes = Routes::install(&cfg, "tun-test").unwrap();
        assert!(ip(&["route", "get", "10.1.2.3"]).contains("dev vpn-test"));
        assert!(ip(&["route", "get", "203.0.113.1"]).contains("dev tun-test"));
        routes.close().unwrap();

        cfg.route_exclude_address = vec!["10.1.2.3/32".parse().unwrap()];
        let mut routes = Routes::install(&cfg, "tun-test").unwrap();
        assert!(ip(&["route", "get", "10.1.2.3"]).contains("dev vpn-test"));
        assert!(ip(&["route", "get", "10.1.2.4"]).contains("dev br-lan"));
        assert!(ip(&["route", "get", "10.2.0.1"]).contains("dev tun-test"));
        routes.close().unwrap();
        assert_eq!(ip(&["rule", "show"]), before);
    }

    #[tokio::test]
    #[ignore = "requires an isolated network namespace"]
    async fn untagged_policy_rule_survives_cleanup() {
        setup_wan();
        ip(&["rule", "add", "pref", "9000", "not", "fwmark", "0x162", "lookup", "2022"]);
        let before = ip(&["-N", "rule", "show"]);
        let cfg = TunConfig { enable: true, route_all: true, route_table: 2022,
            ..Default::default() };
        // Kernel versions differ in whether protocol tags distinguish rules.
        match Routes::install(&cfg, "tun-test") {
            Ok(mut routes) => {
                assert!(ip(&["-N", "rule", "show"]).contains("proto 242"));
                routes.close().unwrap();
            }
            Err(e) => assert!(e.to_string().contains("rule at priority 9000"), "{e}"),
        }
        assert_eq!(ip(&["-N", "rule", "show"]), before);
        assert!(ip(&["route", "show", "table", "2022"]).is_empty());
    }

    #[tokio::test]
    #[ignore = "requires an isolated network namespace"]
    async fn conflicting_default_route_fails_installation() {
        ip(&["link", "add", "tun-test", "type", "dummy"]);
        ip(&["link", "set", "tun-test", "up"]);
        ip(&["route", "add", "default", "dev", "tun-test", "table", "2022"]);
        ip(&["rule", "add", "pref", "9000", "fwmark", "0x163/0x167", "lookup", "2022"]);
        let cfg = TunConfig { enable: true, auto_redirect: true, route_all: true,
            strict_route: true, device_id: "tun-test".into(), route_table: 2022,
            ..Default::default() };
        let error = Routes::install(&cfg, "tun-test").err().unwrap();
        assert!(error.to_string().contains("0.0.0.0/0 in table 2022"));
        let rules = ip(&["rule", "show"]);
        assert_eq!(rules.matches("9000:").count(), 1);
        assert!(!rules.contains("9001:"));
        assert!(ip(&["route", "show", "table", "2022"]).contains("default dev tun-test"));
    }

    #[tokio::test]
    #[ignore = "requires nftables and an isolated network namespace"]
    async fn startup_recovers_owned_rules_after_unsafe_exit_and_config_change() {
        fn nft(args: &[&str]) -> String {
            let output = Command::new("nft").args(args).output().unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            String::from_utf8(output.stdout).unwrap()
        }

        ip(&["link", "add", "tun-test", "type", "dummy"]);
        ip(&["link", "set", "tun-test", "up"]);
        let previous = TunConfig { route_all: true, auto_redirect: true, strict_route: true,
            route_table: 2022, gateway_v6: Some("fd00::1/64".parse().unwrap()),
            ..Default::default() };
        let mut routes = Routes::install(&previous, "tun-test").unwrap();
        // Leave both IPv4 and IPv6 policy rules installed as a killed process would.
        routes.leave_installed();
        drop(routes);
        nft(&["add", "table", "inet", "clash_tun_1234_0"]);
        nft(&["add", "table", "inet", "clash_tun_external"]);
        ip(&["rule", "add", "pref", "9001", "fwmark", "0x163/0x167",
            "protocol", "99", "blackhole"]);

        for family in ["-4", "-6"] {
            let rules = ip(&["-N", family, "rule", "show"]);
            let managed: Vec<_> = rules.lines().filter(|line| line.contains("proto 242")).collect();
            assert!(managed.iter().any(|line| line.starts_with("9000:")), "{rules}");
            assert!(managed.iter().any(|line| line.starts_with("9001:")), "{rules}");
        }

        // Each named device startup recovers this namespace's previous policy,
        // including when auto-redirect and route-all are now disabled.
        let mut routes = Routes::install(&TunConfig::default(), "tun-test").unwrap();
        routes.close().unwrap();
        for family in ["-4", "-6"] {
            assert!(!ip(&["-N", family, "rule", "show"]).contains("proto 242"));
            assert!(ip(&[family, "route", "show", "table", "2022", "proto", "242"]).is_empty());
        }
        let remaining = ip(&["-N", "-4", "rule", "show"]);
        assert!(remaining.lines().any(|line| line.starts_with("9001:")
            && line.contains("proto 99")), "{remaining}");
        let tables = nft(&["list", "tables"]);
        assert!(!tables.contains("clash_tun_1234_0"));
        assert!(tables.contains("clash_tun_external"));
    }

    #[tokio::test]
    #[ignore = "requires an isolated network namespace"]
    async fn explicit_routes_clean_up_owned_prefixes_and_roll_back_partial_setup() {
        ip(&["link", "add", "tun-test", "type", "dummy"]);
        ip(&["link", "add", "eth-test", "type", "dummy"]);
        ip(&["addr", "add", "192.0.2.1/24", "dev", "eth-test"]);
        ip(&["link", "set", "tun-test", "up"]);
        ip(&["link", "set", "eth-test", "up"]);
        ip(&["route", "add", "default", "dev", "eth-test"]);
        ip(&["route", "add", "203.0.113.0/24", "dev", "eth-test", "table", "2022"]);

        let mut cfg = TunConfig {
            enable: true, route_table: 2022, so_mark: Some(3389),
            routes: vec!["198.51.100.0/24".parse().unwrap()],
            route_exclude_address: vec!["198.51.100.128/25".parse().unwrap(),
                "198.51.100.32/27".parse().unwrap()],
            ..Default::default()
        };
        let mut routes = Routes::install(&cfg, "tun-test").unwrap();
        assert!(ip(&["route", "get", "198.51.100.70"]).contains("dev tun-test"));
        assert!(ip(&["route", "get", "198.51.100.70", "mark", "3389"]).contains("dev eth-test"));
        assert!(ip(&["route", "get", "198.51.100.40"]).contains("dev eth-test"));
        assert!(ip(&["route", "get", "198.51.100.130"]).contains("dev eth-test"));
        assert!(!ip(&["route", "show"]).contains("tun-test"));
        routes.close().unwrap();

        cfg.routes.push("203.0.113.0/24".parse().unwrap());
        assert!(Routes::install(&cfg, "tun-test").is_err());
        let table = ip(&["route", "show", "table", "2022"]);
        assert!(!table.contains("198.51.100.64/26"));
        assert!(table.contains("203.0.113.0/24 dev eth-test"));
        let rules = ip(&["rule", "show"]);
        assert!(!rules.contains("8999:"), "{rules}");
        assert!(!rules.contains("9000:"), "{rules}");
    }

    #[tokio::test]
    #[ignore = "requires an isolated network namespace"]
    async fn cleanup_uses_protocol_tag_for_replacement_routes() {
        ip(&["link", "add", "tun-test", "type", "dummy"]);
        ip(&["link", "set", "tun-test", "up"]);
        ip(&["-4", "addr", "add", "192.0.2.1/24", "dev", "tun-test"]);
        ip(&["-6", "addr", "add", "2001:db8::1/64", "dev", "tun-test", "nodad"]);
        let cases = [
            ("-4", "198.51.100.0/26", "198.51.101.0/26", "198.51.102.0/26", "192.0.2.2"),
            ("-6", "2001:db8:1::/64", "2001:db8:2::/64", "2001:db8:3::/64", "2001:db8::2"),
        ];
        ip(&["link", "add", "wan-test", "type", "dummy"]);
        ip(&["link", "set", "wan-test", "up"]);
        ip(&["-6", "addr", "add", "2001:db8:4::1/64", "dev", "wan-test", "nodad"]);
        ip(&["-6", "route", "add", "default", "dev", "wan-test"]);
        let cfg = TunConfig {
            route_table: 2022,
            gateway_v6: Some("2001:db8::1/64".parse().unwrap()),
            routes: cases.iter().flat_map(|(_, gateway, external, owned, _)|
                [gateway, external, owned].map(|net| net.parse().unwrap())).collect(),
            ..Default::default()
        };
        let mut routes = Routes::install(&cfg, "tun-test").unwrap();
        assert!(ip(&["-6", "route", "get", "2001:db8:1::1"]).contains("dev tun-test"));
        assert!(ip(&["-6", "route", "get", "2001:db8:1::1", "mark", "0x162"]).contains("dev wan-test"));
        for (family, gateway, external, _, hop) in cases {
            // The protocol tag still owns this route after a gateway is added.
            ip(&[family, "route", "replace", "table", "2022", gateway, "via", hop, "dev", "tun-test", "proto", "242"]);
            ip(&[family, "route", "replace", "table", "2022", external, "dev", "tun-test", "proto", "static"]);
        }
        routes.close().unwrap();
        for (family, gateway, external, owned, _) in cases {
            let table = ip(&[family, "route", "show", "table", "2022"]);
            assert!(!table.contains(gateway), "{table}");
            assert!(table.contains(&format!("{external} dev tun-test proto static")), "{table}");
            assert!(!table.contains(owned), "{table}");
        }
    }

}
