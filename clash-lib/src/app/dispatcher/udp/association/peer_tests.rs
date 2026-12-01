use super::*;
use super::super::{ReplyActivity, tests::inert_flow};
use std::sync::atomic::{AtomicBool, Ordering};

fn state(address: SocksAddr, original: SocksAddr) -> Arc<FlowState> {
    let mut flow = inert_flow();
    let state = Arc::get_mut(&mut flow.state).unwrap();
    state.target = address.clone();
    state.original = original;
    state.aliases = vec![address];
    state.closed = Arc::new(AtomicBool::new(false));
    state.activity = Arc::new(ReplyActivity::new());
    let state = flow.state.clone();
    drop(flow);
    state.closed.store(false, Ordering::Relaxed);
    state
}

#[tokio::test]
async fn real_ip_history_drops_peer_owners_and_still_prevents_fake_ip_rebinding() {
    let address: SocksAddr = "192.0.2.1:53".parse::<SocketAddr>().unwrap().into();
    let mut table = PeerTable::default();
    let first = state(address.clone(), address.clone());
    table.register(&first).unwrap();
    table.remove(&first, &HashMap::new());
    assert!(table.peers.is_empty());
    assert_eq!(table.real_history.len(), 1);
    assert_eq!(table.reply(&address), (None, None));
    let fake = state(address.clone(), "198.18.0.1:53".parse::<SocketAddr>().unwrap().into());
    assert_eq!(table.register(&fake).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    let again = state(address.clone(), address.clone());
    table.register(&again).unwrap();
    assert!(table.real_history.is_empty());
    assert_eq!(table.reply(&address).0, Some(again.id));
}

#[tokio::test]
async fn address_restoration_history_survives_owner_removal() {
    let real: SocksAddr = "192.0.2.1:53".parse::<SocketAddr>().unwrap().into();
    let fake: SocksAddr = "198.18.0.1:53".parse::<SocketAddr>().unwrap().into();
    let domain = SocksAddr::Domain("example.test".into(), 53);
    for original in [fake, domain] {
        let mut table = PeerTable::default();
        let flow = state(real.clone(), original.clone());
        table.register(&flow).unwrap();
        table.remove(&flow, &HashMap::new());
        assert_eq!(table.reply(&real), (None, Some(&original)));
        assert!(table.real_history.is_empty());
    }
}

#[tokio::test]
async fn compacting_history_reclaims_heavy_buckets_after_many_real_flows() {
    let mut table = PeerTable::default();
    let mut flows = HashMap::new();
    for port in 1..=256 {
        let address: SocksAddr = SocketAddr::from(([192, 0, 2, 1], port)).into();
        let flow = state(address.clone(), address);
        table.register(&flow).unwrap();
        flows.insert(flow.id, flow);
    }
    let capacity = table.peers.capacity();
    while let Some(id) = flows.keys().next().copied() {
        let flow = flows.remove(&id).unwrap();
        table.remove(&flow, &flows);
    }
    assert!(table.peers.is_empty());
    assert_eq!(table.real_history.len(), 256);
    assert!(table.peers.capacity() < capacity);
}

#[tokio::test]
async fn stale_real_and_restoration_history_evicts_past_max_peers() {
    let mut table = PeerTable::default();
    let empty = HashMap::new();
    for index in 0..(MAX_PEERS + 32) {
        let port = ((index % 60000) + 1) as u16;
        let ip = std::net::Ipv4Addr::from((0x0a00_0000u32) + (index / 60000) as u32);
        let real: SocksAddr = SocketAddr::from((ip, port)).into();
        let original = if index % 2 == 0 {
            real.clone()
        } else {
            SocksAddr::Domain(format!("host-{index}.test").into(), port)
        };
        let flow = state(real, original);
        table.register(&flow).unwrap();
        table.remove(&flow, &empty);
    }
    assert!(table.peers.len() + table.real_history.len() <= MAX_PEERS);
    assert_eq!(table.active_peers, 0);
}

#[tokio::test]
async fn full_active_peers_still_reject_new_entries_with_oom() {
    let mut table = PeerTable::default();
    let mut flows = HashMap::new();
    for index in 0..MAX_PEERS {
        let port = ((index % 60000) + 1) as u16;
        let ip = std::net::Ipv4Addr::from((0x0a00_0000u32) + (index / 60000) as u32);
        let addr: SocksAddr = SocketAddr::from((ip, port)).into();
        let flow = state(addr.clone(), addr);
        table.register(&flow).unwrap();
        flows.insert(flow.id, flow);
    }
    let extra_addr: SocksAddr = "192.0.2.250:9999".parse::<SocketAddr>().unwrap().into();
    let extra = state(extra_addr.clone(), extra_addr);
    assert_eq!(table.register(&extra).unwrap_err().kind(), io::ErrorKind::OutOfMemory);
}

#[tokio::test]
async fn contested_peers_tracks_multi_flow_aliases_and_switches_sender() {
    let mut table = PeerTable::default();
    let addr_a: SocksAddr = "192.0.2.10:443".parse::<SocketAddr>().unwrap().into();
    let addr_b: SocksAddr = "192.0.2.11:443".parse::<SocketAddr>().unwrap().into();

    let flow_a1 = state(addr_a.clone(), addr_a.clone());
    let flow_b = state(addr_b.clone(), addr_b.clone());
    table.register(&flow_a1).unwrap();
    table.register(&flow_b).unwrap();
    assert_eq!(table.contested_peers, 0);

    let flow_a2 = state(addr_a.clone(), addr_a.clone());
    table.register(&flow_a2).unwrap();
    assert_eq!(table.contested_peers, 1);
    assert_eq!(table.reply(&addr_a).0, Some(flow_a2.id));

    table.select_sender(&flow_a1);
    assert_eq!(table.reply(&addr_a).0, Some(flow_a1.id));
    table.select_sender(&flow_a2);
    assert_eq!(table.reply(&addr_a).0, Some(flow_a2.id));

    let mut remaining = HashMap::from([(flow_a1.id, flow_a1.clone()), (flow_b.id, flow_b.clone())]);
    table.remove(&flow_a2, &remaining);
    assert_eq!(table.contested_peers, 0);
    assert_eq!(table.reply(&addr_a).0, Some(flow_a1.id));

    remaining.remove(&flow_a1.id);
    table.remove(&flow_a1, &remaining);
    remaining.remove(&flow_b.id);
    table.remove(&flow_b, &remaining);
    assert_eq!(table.contested_peers, 0);
}
