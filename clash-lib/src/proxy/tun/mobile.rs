use crate::{Error, config::config::TunConfig};
use crate::config::internal::tun::{TunDevice, parse_device_id};

pub(super) fn validate(cfg: &TunConfig) -> Result<(u32, u16), Error> {
    let TunDevice::FileDescriptor(fd) = parse_device_id(&cfg.device_id)? else {
        return Err(Error::InvalidConfig("mobile TUN requires a valid fd:// descriptor".into()));
    };
    if cfg.route_all || cfg.auto_detect_interface || !cfg.routes.is_empty()
        || !cfg.route_exclude_address.is_empty() {
        return Err(Error::InvalidConfig(
            "mobile TUN routes and outbound network must be configured by the VPN host; disable auto-route and auto-detect-interface".into(),
        ));
    }
    let mtu = cfg.mtu.unwrap_or(1500);
    if mtu < 1280 {
        return Err(Error::InvalidConfig("mobile TUN MTU must be at least 1280".into()));
    }
    Ok((fd, mtu))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> TunConfig {
        TunConfig { enable: true, device_id: "fd://42".into(), ..Default::default() }
    }

    #[test]
    fn host_mtu_is_used_without_device_ioctl() {
        let mut cfg = config();
        assert_eq!(validate(&cfg).unwrap(), (42, 1500));
        cfg.mtu = Some(9000);
        assert_eq!(validate(&cfg).unwrap(), (42, 9000));
        cfg.mtu = Some(1279);
        assert!(validate(&cfg).is_err());
        cfg.mtu = Some(1280);
        assert_eq!(validate(&cfg).unwrap(), (42, 1280));
    }

    #[test]
    fn rejects_invalid_descriptors_and_host_route_conflicts() {
        let mut cfg = config();
        for device in ["fd://", "fd://-1", "fd://4294967295", "dev://tun0"] {
            cfg.device_id = device.into();
            assert!(validate(&cfg).is_err(), "{device}");
        }
        cfg = config();
        cfg.route_all = true;
        assert!(validate(&cfg).is_err());
        cfg = config();
        cfg.auto_detect_interface = true;
        assert!(validate(&cfg).is_err());
        cfg = config();
        cfg.routes.push("0.0.0.0/0".parse().unwrap());
        assert!(validate(&cfg).is_err());
    }
}
