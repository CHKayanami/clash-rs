//! Rules applied before static map lookups. A prefix is redundant only
//! when the entire network is covered by an inline destination check.
#[inline(always)]
pub fn dst_port(port: u16, tproxy: u16) -> bool {
    matches!(port, 22 | 67 | 68 | 5353) || port == tproxy
}

#[inline(always)]
pub fn src_port(port: u16, tproxy: u16) -> bool {
    matches!(port, 53 | 123) || dst_port(port, tproxy)
}

#[inline(always)]
pub fn dst_v4(ip: [u8; 4], prefix: u8) -> bool {
    (prefix >= 8 && matches!(ip[0], 0 | 127))
        || (prefix >= 16 && ip[0] == 169 && ip[1] == 254)
        || (prefix >= 4 && ip[0] & 0xf0 == 0xe0)
        || (prefix == 32 && ip == [255; 4])
}

#[inline(always)]
pub fn dst_v6(ip: &[u8; 16], prefix: u8) -> bool {
    (prefix >= 127 && ip[..15] == [0; 15] && ip[15] <= 1)
        || (prefix >= 10 && ip[0] == 0xfe && ip[1] & 0xc0 == 0x80)
        || (prefix >= 8 && ip[0] == 0xff)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_rules_match_inline_set_and_tproxy_port() {
        for p in [22, 67, 68, 5353, 12345] {
            assert!(dst_port(p, 12345));
            assert!(src_port(p, 12345));
        }
        for p in [53, 123] {
            assert!(!dst_port(p, 12345));
            assert!(src_port(p, 12345));
        }
        for p in [80, 443, 8080] {
            assert!(!dst_port(p, 12345));
            assert!(!src_port(p, 12345));
        }
    }

    #[test]
    fn dst_v4_prefix_boundaries() {
        assert!(dst_v4([0, 0, 0, 0], 8));
        assert!(!dst_v4([0, 0, 0, 0], 7));
        assert!(dst_v4([127, 0, 0, 0], 8));
        assert!(!dst_v4([127, 0, 0, 0], 7));
        assert!(dst_v4([169, 254, 0, 0], 16));
        assert!(!dst_v4([169, 254, 0, 0], 15));
        assert!(dst_v4([224, 0, 0, 0], 4));
        assert!(!dst_v4([224, 0, 0, 0], 3));
        assert!(dst_v4([239, 255, 255, 255], 32));
        assert!(!dst_v4([240, 0, 0, 0], 4));
        assert!(dst_v4([255, 255, 255, 255], 32));
        assert!(!dst_v4([255, 255, 255, 254], 31));
        assert!(!dst_v4([192, 168, 1, 1], 32));
    }

    #[test]
    fn dst_v6_prefix_boundaries() {
        let mut lo = [0u8; 16];
        assert!(dst_v6(&lo, 128));
        assert!(dst_v6(&lo, 127));
        assert!(!dst_v6(&lo, 126));
        lo[15] = 1;
        assert!(dst_v6(&lo, 128));
        lo[15] = 2;
        assert!(!dst_v6(&lo, 128));

        let mut ll = [0u8; 16];
        ll[0] = 0xfe;
        ll[1] = 0x80;
        assert!(dst_v6(&ll, 10));
        assert!(!dst_v6(&ll, 9));
        ll[1] = 0xc0;
        assert!(!dst_v6(&ll, 10));

        let mut mc = [0u8; 16];
        mc[0] = 0xff;
        assert!(dst_v6(&mc, 8));
        assert!(!dst_v6(&mc, 7));
    }
}
