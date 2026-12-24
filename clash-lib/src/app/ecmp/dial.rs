use std::{io, sync::Arc};

use super::{
    config::EcmpMode,
    pool::{AcquireAttempt, EcmpPortLease, EcmpTarget, PortFeedback},
    scope::{ResolvedIps, ScopeView},
    stats::{BusinessOutcome, FallbackReason},
};

#[inline]
pub(crate) fn is_remote_refused(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    )
}

#[inline]
pub(crate) fn classify_path_error_feedback(err: &io::Error) -> PortFeedback {
    if err.kind() == io::ErrorKind::TimedOut {
        PortFeedback::Timeout
    } else {
        PortFeedback::PathError
    }
}

/// Fast-path pre-check before acquiring a preferred port lease (and before
/// scope resolution on TCP), shared by TCP and QUIC dialing paths.
#[inline]
pub(crate) fn precheck_preferred_dial(
    target: &EcmpTarget,
    dst_is_v6: bool,
) -> Option<BusinessOutcome> {
    if !target.is_enabled() {
        return Some(BusinessOutcome::Fallback(FallbackReason::Inactive));
    }
    if target.config.mode == EcmpMode::Observe {
        return Some(BusinessOutcome::ObserveOrdinary);
    }
    if !target.config.ip_version.allows(dst_is_v6) {
        return Some(BusinessOutcome::Fallback(FallbackReason::Inactive));
    }
    None
}

/// Trigger a deduplicated on-demand scope refresh when a DNS resolution
/// confirms that the target's active scope address family returned no records
/// (not a transient lookup error) while another usable address family exists.
#[inline]
pub(crate) fn maybe_refresh_scope_for_resolved_ips(
    target: &EcmpTarget,
    resolved: &ResolvedIps,
) {
    if !target.is_enabled() {
        return;
    }
    let lost_v4 = target.scope_is_ipv4()
        && resolved.v4.is_none()
        && !resolved.v4_failed
        && resolved.v6.is_some();
    let lost_v6 = target.scope_is_ipv6()
        && resolved.v6.is_none()
        && !resolved.v6_failed
        && resolved.v4.is_some();
    if lost_v4 || lost_v6 {
        target.request_scope_refresh();
    }
}

pub(crate) enum PreferredLeaseOutcome {
    Leased(EcmpPortLease),
    Fallback(BusinessOutcome),
}

/// Acquire a preferred port lease after `precheck_preferred_dial` has passed.
pub(crate) fn acquire_preferred_lease<S: ScopeView + ?Sized>(
    target: &Arc<EcmpTarget>,
    scope: &S,
) -> PreferredLeaseOutcome {
    match target.try_acquire_preferred_port(scope) {
        AcquireAttempt::Leased(lease) => PreferredLeaseOutcome::Leased(lease),
        AcquireAttempt::NoPort(reason) => {
            PreferredLeaseOutcome::Fallback(BusinessOutcome::Fallback(reason))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::*;
    use crate::app::ecmp::{
        EcmpManager, EcmpOption, GlobalEcmpConfig, config::EcmpIpVersion,
        scope::PoolScope,
    };

    #[test]
    fn resolved_ips_refresh_triggers_only_on_active_family_disappearance() {
        let mgr = EcmpManager::new(GlobalEcmpConfig::default());
        let target = mgr
            .register_target(
                "dual-stack-node".to_string(),
                "edge.example.test".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

        target.ensure_scope(PoolScope {
            dst_addr: SocketAddr::new(v4, 443),
            local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        });

        // Dual-stack resolution still contains IPv4: no refresh needed.
        maybe_refresh_scope_for_resolved_ips(
            &target,
            &ResolvedIps {
                v4: Some(v4),
                v6: Some(v6),
                ..Default::default()
            },
        );
        assert!(!target.has_scope_refresh_requested());

        // Transient A query failure with working AAAA must NOT look like
        // confirmed IPv4 disappearance.
        maybe_refresh_scope_for_resolved_ips(
            &target,
            &ResolvedIps {
                v4: None,
                v6: Some(v6),
                v4_failed: true,
                v6_failed: false,
            },
        );
        assert!(!target.has_scope_refresh_requested());

        // Empty resolution: do not spuriously request refresh.
        maybe_refresh_scope_for_resolved_ips(&target, &ResolvedIps::default());
        assert!(!target.has_scope_refresh_requested());

        // IPv4 cleanly returned no records and IPv6 exists: trigger refresh.
        maybe_refresh_scope_for_resolved_ips(
            &target,
            &ResolvedIps {
                v4: None,
                v6: Some(v6),
                v4_failed: false,
                v6_failed: false,
            },
        );
        assert!(target.has_scope_refresh_requested());
        target.take_all_scope_refresh_requests();

        // IPv6 scope: transient AAAA failure must NOT trigger refresh.
        target.ensure_scope(PoolScope {
            dst_addr: SocketAddr::new(v6, 443),
            local_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            iface_name: None,
            so_mark: None,
        });
        maybe_refresh_scope_for_resolved_ips(
            &target,
            &ResolvedIps {
                v4: Some(v4),
                v6: None,
                v4_failed: false,
                v6_failed: true,
            },
        );
        assert!(!target.has_scope_refresh_requested());

        // IPv6 scope switching back to IPv4-only cleanly triggers refresh.
        maybe_refresh_scope_for_resolved_ips(
            &target,
            &ResolvedIps {
                v4: Some(v4),
                v6: None,
                v4_failed: false,
                v6_failed: false,
            },
        );
        assert!(target.has_scope_refresh_requested());
        target.take_all_scope_refresh_requests();

        // Disabled target does not trigger refresh.
        target.set_enabled(false);
        maybe_refresh_scope_for_resolved_ips(
            &target,
            &ResolvedIps {
                v4: Some(v4),
                v6: None,
                ..Default::default()
            },
        );
        assert!(!target.has_scope_refresh_requested());
    }

    #[test]
    fn precheck_preferred_dial_handles_disabled_observe_and_ip_version() {
        let mgr = EcmpManager::new(GlobalEcmpConfig::default());

        let live_v4 = mgr
            .register_target(
                "live-v4".to_string(),
                "edge.example.test".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    ip_version: EcmpIpVersion::Ipv4,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(precheck_preferred_dial(&live_v4, false), None);
        assert_eq!(
            precheck_preferred_dial(&live_v4, true),
            Some(BusinessOutcome::Fallback(FallbackReason::Inactive))
        );
        live_v4.set_enabled(false);
        assert_eq!(
            precheck_preferred_dial(&live_v4, false),
            Some(BusinessOutcome::Fallback(FallbackReason::Inactive))
        );

        let observe = mgr
            .register_target(
                "observe-node".to_string(),
                "edge.example.test".to_string(),
                443,
                &EcmpOption {
                    enabled: true,
                    mode: EcmpMode::Observe,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            precheck_preferred_dial(&observe, false),
            Some(BusinessOutcome::ObserveOrdinary)
        );
    }
}
