use std::{future::Future, io, net::{IpAddr, Ipv4Addr, Ipv6Addr}, thread};

use futures::stream::TryStreamExt;
use ipnet::IpNet;
use netlink_packet_route::{
    AddressFamily,
    route::{RouteAddress, RouteAttribute, RouteMessage, RouteProtocol},
    rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage, RulePortRange},
};
use rtnetlink::{Handle, IpVersion, RouteMessageBuilder, new_connection};
use tokio::{runtime::{Builder, Handle as RuntimeHandle, RuntimeFlavor}, task::{block_in_place, spawn_blocking}};
use tracing::warn;

use crate::{
    app::net::{get_interface_by_name, get_outbound_interface},
    common::errors::new_io_error,
    config::internal::{config::TunConfig, tun::AUTO_REDIRECT_BYPASS_MARK},
};

use super::super::auto_redirect::{AutoRedirect, INPUT_MARK as AUTO_REDIRECT_MARK};

const FIB_RULE_INVERT: RuleFlags = RuleFlags::from_bits_retain(0x02);
const MAIN_TABLE: u32 = 254;
const DEFAULT_IPROUTE2_RULE_INDEX: u32 = 9000;
const DEFAULT_SO_MARK: u32 = 0x162;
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

struct RouteLocation {
    destination: IpNet,
    table: u32,
    index: u32,
}

impl RouteLocation {
    fn from_message(message: &RouteMessage) -> Option<Self> {
        let prefix = message.header.destination_prefix_length;
        let mut address = None;
        let mut table = u32::from(message.header.table);
        let mut index = None;
        for attr in &message.attributes {
            match attr {
                RouteAttribute::Table(value) => table = *value,
                RouteAttribute::Destination(RouteAddress::Inet(ip)) => address = Some(IpAddr::V4(*ip)),
                RouteAttribute::Destination(RouteAddress::Inet6(ip)) => address = Some(IpAddr::V6(*ip)),
                RouteAttribute::Oif(value) => index = Some(*value),
                _ => {}
            }
        }
        let address = match (address, message.header.address_family, prefix) {
            (Some(ip), _, _) => ip,
            (None, AddressFamily::Inet, 0) => Ipv4Addr::UNSPECIFIED.into(),
            (None, AddressFamily::Inet6, 0) => Ipv6Addr::UNSPECIFIED.into(),
            _ => return None,
        };
        let destination = IpNet::new(address, prefix).ok()?.trunc();
        Some(Self { destination, table, index: index? })
    }
}

fn route_dump_request(family: AddressFamily) -> RouteMessage {
    let mut request = RouteMessage::default();
    request.header.address_family = family;
    request
}

async fn verify_existing_route_interface(handle: &Handle, expected: RouteLocation)
    -> io::Result<()> {
    let RouteLocation { destination, table, index } = expected;
    let description = if destination.prefix_len() == 0 { "default route" } else { "route" };
    let family = if destination.addr().is_ipv4() { AddressFamily::Inet } else { AddressFamily::Inet6 };
    let mut stream = handle.route().get(route_dump_request(family)).execute();
    while let Some(message) = stream.try_next().await.map_err(new_io_error)? {
        let Some(existing) = RouteLocation::from_message(&message) else { continue; };
        if existing.destination != destination || existing.table != table { continue; }
        if existing.index == index {
            warn!("{description} for {destination} in table {table} already exists on expected interface index {index}, maintaining");
            return Ok(());
        }
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!(
            "{description} for {destination} in table {table} already exists on interface index {}, expected {index}",
            existing.index,
        )));
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, format!(
        "{description} for {destination} in table {table} already exists but matching interface could not be verified",
    )))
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

fn rule_table(rule: &RuleMessage) -> u32 {
    rule.attributes.iter().find_map(|attr| match attr {
        RuleAttribute::Table(table) => Some(*table),
        _ => None,
    }).unwrap_or(u32::from(rule.header.table))
}

fn rule_mark(rule: &RuleMessage) -> (u32, u32) {
    let mut mark = 0;
    let mut mask = None;
    for attr in &rule.attributes {
        match attr {
            RuleAttribute::FwMark(value) => mark = *value,
            RuleAttribute::FwMask(value) => mask = Some(*value),
            _ => {}
        }
    }
    (mark, mask.unwrap_or(if mark == 0 { 0 } else { u32::MAX }))
}

fn policy_attributes(rule: &RuleMessage) -> impl Iterator<Item = &RuleAttribute> {
    rule.attributes.iter().filter(|attr| !matches!(attr,
        RuleAttribute::Protocol(_) | RuleAttribute::Table(_) | RuleAttribute::Priority(0)
        | RuleAttribute::FwMark(_) | RuleAttribute::FwMask(_)
        | RuleAttribute::SuppressPrefixLen(u32::MAX) | RuleAttribute::SuppressIfGroup(u32::MAX)
    ))
}

fn same_policy(left: &RuleMessage, right: &RuleMessage) -> bool {
    let a = &left.header;
    let b = &right.header;
    a.family == b.family && a.action == b.action && a.tos == b.tos
        && a.src_len == b.src_len && a.dst_len == b.dst_len
        && a.flags.contains(FIB_RULE_INVERT) == b.flags.contains(FIB_RULE_INVERT)
        && (a.action != RuleAction::ToTable || rule_table(left) == rule_table(right))
        && rule_mark(left) == rule_mark(right)
        && policy_attributes(left).count() == policy_attributes(right).count()
        && policy_attributes(left).all(|attr| policy_attributes(right).any(|other| attr == other))
}

async fn recover_rules(handle: &Handle, auto_redirect: bool) -> io::Result<Vec<RuleMessage>> {
    let mut owned = Vec::new();
    let mut external = Vec::new();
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
            } else {
                external.push(rule);
            }
        }
    }

    if auto_redirect || owned.iter().any(|rule| {
        !rule.header.flags.contains(FIB_RULE_INVERT) && rule_mark(rule).0 == AUTO_REDIRECT_MARK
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
    Ok(external)
}

/// A managed TUN owns tagged routes in its network namespace.
#[derive(Default)]
pub(in crate::proxy::tun) struct Routes {
    cleanup_routes: bool,
    rules: Vec<RuleMessage>,
}

impl Routes {
    pub fn install(cfg: &TunConfig, name: &str) -> io::Result<Self> {
        let mut routes = Self::default();
        run_netlink(routes.apply(cfg, name))?;
        Ok(routes)
    }

    async fn apply(&mut self, cfg: &TunConfig, name: &str) -> io::Result<()> {
        let handle = netlink_handle().await?;
        let external_rules = recover_rules(&handle, cfg.auto_redirect).await?;
        remove_tagged_routes(&handle).await?;
        self.cleanup_routes = true;
        if cfg.route_all || !cfg.routes.is_empty() {
            let interface = get_interface_by_name(name).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("tun interface {name} not found"))
            })?;
            if cfg.route_all {
                self.add_policy(&handle, &external_rules, cfg, interface.index).await?;
            } else {
                for destination in &cfg.routes {
                    self.add_prefix(&handle, interface.index, destination, MAIN_TABLE).await?;
                }
            }
        }
        if !cfg.auto_redirect && !cfg.route_exclude_address.is_empty()
            && let Some(interface) = get_outbound_interface()
        {
            for destination in &cfg.route_exclude_address {
                if let Err(error) = self.add_prefix(&handle, interface.index, destination, MAIN_TABLE).await {
                    warn!("failed to add TUN bypass route for {destination}: {error}");
                }
            }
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
        match handle.route().add(message).execute().await {
            Ok(()) => Ok(()),
            Err(error) if has_errno(&error, libc::EEXIST) => {
                verify_existing_route_interface(handle, RouteLocation { destination, table, index }).await
            }
            Err(error) => Err(new_io_error(error)),
        }
    }

    async fn add_rule(&mut self, handle: &Handle, external: &[RuleMessage], family: AddressFamily, action: RuleAction,
        priority: u32, flags: RuleFlags, attributes: impl IntoIterator<Item = RuleAttribute>) -> io::Result<()> {
        let mut request = handle.rule().add().action(action).priority(priority);
        let message = request.message_mut();
        message.header.family = family;
        message.header.flags |= flags;
        message.attributes.extend(attributes);
        if external.iter().any(|rule| same_policy(rule, message)) {
            warn!(?family, priority, "keeping existing TUN policy rule without Clash ownership");
            return Ok(());
        }
        message.attributes.push(RuleAttribute::Protocol(TUN_PROTOCOL));
        let message = message.clone();
        request.execute().await.map_err(new_io_error)?;
        self.rules.push(message);
        Ok(())
    }

    async fn add_policy(&mut self, handle: &Handle, external: &[RuleMessage], cfg: &TunConfig, index: u32)
        -> io::Result<()> {
        let table = cfg.route_table;
        let priority = cfg.iproute2_rule_index.unwrap_or(DEFAULT_IPROUTE2_RULE_INDEX);
        let mask = auto_redirect_rule_mask(cfg);
        let mark = if cfg.auto_redirect { AUTO_REDIRECT_MARK }
            else { cfg.so_mark.unwrap_or(DEFAULT_SO_MARK) };
        let ipv6 = cfg.gateway_v6.is_some();

        self.add_prefix(handle, index, &"0.0.0.0/0".parse().unwrap(), table).await?;
        if ipv6 {
            self.add_prefix(handle, index, &"::/0".parse().unwrap(), table).await?;
        }

        let families = [AddressFamily::Inet, AddressFamily::Inet6];
        let families = &families[..if ipv6 { 2 } else { 1 }];
        for &family in families {
            let attrs = [RuleAttribute::Table(table), RuleAttribute::FwMark(mark)]
                .into_iter().chain(mask.map(RuleAttribute::FwMask));
            let flags = if mask.is_none() { FIB_RULE_INVERT } else { RuleFlags::empty() };
            self.add_rule(handle, external, family, RuleAction::ToTable, priority, flags, attrs).await?;
        }
        if !cfg.auto_redirect {
            for &family in families {
                self.add_rule(handle, external, family, RuleAction::ToTable, priority.saturating_sub(1), RuleFlags::empty(),
                    [RuleAttribute::Table(MAIN_TABLE), RuleAttribute::SuppressPrefixLen(0)]).await?;
            }
            if cfg.dns_hijack.is_enabled() {
                for &family in families {
                    self.add_rule(handle, external, family, RuleAction::ToTable, priority.saturating_sub(2), RuleFlags::empty(),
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
                self.add_rule(handle, external, family, RuleAction::Blackhole, priority.saturating_add(1), RuleFlags::empty(), attrs).await?;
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

    #[tokio::test]
    #[ignore = "requires an isolated network namespace"]
    async fn policy_cleanup_preserves_preexisting_default_and_rule() {
        ip(&["link", "add", "tun-test", "type", "dummy"]);
        ip(&["link", "set", "tun-test", "up"]);
        ip(&["route", "add", "default", "dev", "tun-test", "table", "2022"]);
        ip(&["rule", "add", "pref", "9000", "fwmark", "0x163/0x167", "lookup", "2022"]);
        let cfg = TunConfig { enable: true, auto_redirect: true, route_all: true,
            strict_route: true, device_id: "tun-test".into(), route_table: 2022,
            ..Default::default() };
        let mut routes = Routes::install(&cfg, "tun-test").unwrap();
        assert!(ip(&["rule", "show"]).contains("9001:"));
        routes.close().unwrap();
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
        ip(&["route", "add", "198.51.100.0/26", "dev", "tun-test"]);
        ip(&["route", "add", "198.51.100.128/26", "dev", "eth-test"]);

        let mut cfg = TunConfig {
            enable: true,
            routes: ["198.51.100.0/26", "198.51.100.64/26"].map(|net| net.parse().unwrap()).to_vec(),
            route_exclude_address: vec!["203.0.113.0/24".parse().unwrap()],
            ..Default::default()
        };
        let mut routes = Routes::install(&cfg, "tun-test").unwrap();
        let table = ip(&["route", "show"]);
        assert!(table.contains("198.51.100.64/26 dev tun-test"));
        assert!(table.contains("203.0.113.0/24 dev eth-test"));
        routes.close().unwrap();

        cfg.routes.push("198.51.100.128/26".parse().unwrap());
        assert!(Routes::install(&cfg, "tun-test").is_err());
        let table = ip(&["route", "show"]);
        assert!(!table.contains("198.51.100.64/26"));
        assert!(!table.contains("203.0.113.0/24"));
        assert!(table.contains("198.51.100.0/26 dev tun-test"));
        assert!(table.contains("198.51.100.128/26 dev eth-test"));
    }

    #[tokio::test]
    #[ignore = "requires an isolated network namespace"]
    async fn cleanup_uses_protocol_tag_for_replacement_routes() {
        ip(&["link", "add", "tun-test", "type", "dummy"]);
        ip(&["link", "set", "tun-test", "up"]);
        ip(&["-4", "addr", "add", "192.0.2.1/24", "dev", "tun-test"]);
        ip(&["-6", "addr", "add", "2001:db8::1/64", "dev", "tun-test", "nodad"]);
        let cases = [
            ("-4", "198.51.100.0/26", "198.51.100.64/26", "198.51.100.128/26", "192.0.2.2"),
            ("-6", "2001:db8:1::/64", "2001:db8:2::/64", "2001:db8:3::/64", "2001:db8::2"),
        ];
        let cfg = TunConfig {
            routes: cases.iter().flat_map(|(_, gateway, external, owned, _)|
                [gateway, external, owned].map(|net| net.parse().unwrap())).collect(),
            ..Default::default()
        };
        let mut routes = Routes::install(&cfg, "tun-test").unwrap();
        for (family, gateway, external, _, hop) in cases {
            // The protocol tag still owns this route after a gateway is added.
            ip(&[family, "route", "replace", gateway, "via", hop, "dev", "tun-test", "proto", "242"]);
            ip(&[family, "route", "replace", external, "dev", "tun-test", "proto", "static"]);
        }
        routes.close().unwrap();
        for (family, gateway, external, owned, _) in cases {
            let table = ip(&[family, "route", "show"]);
            assert!(!table.contains(gateway), "{table}");
            assert!(table.contains(&format!("{external} dev tun-test proto static")), "{table}");
            assert!(!table.contains(owned), "{table}");
        }
    }

}
