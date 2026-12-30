use ipnet::IpNet;

/// Keep the original prefix length so splitting around exclusions never
/// increases a route's priority relative to the main table.
pub(super) fn exclude_networks(networks: &Vec<IpNet>, excludes: &Vec<IpNet>)
    -> Vec<(IpNet, u8)> {
    let mut routes: Vec<_> = IpNet::aggregate(networks).into_iter()
        .map(|net| (net, net.prefix_len())).collect();
    if excludes.is_empty() { return routes; }
    for exclude in IpNet::aggregate(excludes) {
        let mut pending = routes;
        routes = Vec::new();
        while let Some((net, original_len)) = pending.pop() {
            if exclude.contains(&net) { continue; }
            if net.contains(&exclude) {
                let subnets = net.subnets(net.prefix_len() + 1).unwrap();
                pending.extend(subnets.map(|child| (child, original_len)));
            } else {
                routes.push((net, original_len));
            }
        }
        if routes.is_empty() { break; }
    }
    routes
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use super::*;

    #[test]
    fn normalized_prefixes_and_exact_host_exclusions() {
        let networks = ["192.0.2.1/24", "192.0.2.2/24", "192.0.2.5/32",
            "2001:db8::1/128", "2001:db8::1/128"].map(|s| s.parse().unwrap()).to_vec();
        let expected = vec![("192.0.2.0/24".parse().unwrap(), 24),
            ("2001:db8::1/128".parse().unwrap(), 128)];
        assert_eq!(exclude_networks(&networks, &Vec::new()), expected);
        let hosts = vec![networks[2], networks[3]];
        assert!(exclude_networks(&hosts, &hosts).is_empty());
        let result = exclude_networks(&networks, &hosts);
        assert!(result.iter().all(|(_, len)| *len == 24));
        assert!(!result.iter().any(|(net, _)| hosts.iter().any(|host| net.contains(host))));
        assert!(result.iter().any(|(net, _)| net.contains(&"192.0.2.6".parse::<IpAddr>().unwrap())));
    }

    #[test]
    fn exclusions_preserve_lan_and_ipv6_routes_without_installing_bypasses() {
        let networks = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        let excludes = vec!["192.168.0.0/16".parse().unwrap(), "fd00::/8".parse().unwrap()];
        let result = exclude_networks(&networks, &excludes);
        for (network, _) in &result {
            for exclude in &excludes {
                assert!(!network.contains(exclude));
                assert!(!exclude.contains(network));
            }
        }
        for address in ["8.8.8.8", "192.167.255.255", "192.169.0.0", "2001:db8::1"] {
            let address: IpAddr = address.parse().unwrap();
            assert!(result.iter().any(|(network, _)| network.contains(&address)));
        }
        assert!(exclude_networks(&vec!["10.0.0.0/8".parse().unwrap()],
            &vec!["0.0.0.0/0".parse().unwrap()]).is_empty());
    }
}
