use super::{EcmpTarget, inventory::us_to_ms};
use super::super::{
    clock::{mono_to_unix, now_mono, now_unix},
    planner,
    quality::round_ms,
    stats::{
        EcmpPortEntrySnapshot, EcmpProxySummary, EcmpTargetSnapshot,
        EcmpTargetStatsSnapshot,
    },
};

pub(super) const TOP_PORTS_SNAPSHOT_LIMIT: usize = 32;

impl EcmpTarget {
    #[cfg(test)]
    pub fn snapshot(&self) -> EcmpTargetSnapshot {
        self.snapshot_with_identity(String::new(), String::new())
    }

    pub fn snapshot_with_identity(
        &self,
        id: String,
        provider: String,
    ) -> EcmpTargetSnapshot {
        let now = now_mono();
        let now_u = now_unix();
        let mut inner = self.inner.lock();
        inner.ports.drain_expired_cooling(now);
        let cooling = inner.ports.cooling_good.len();
        let cut = inner.baseline.cut;
        let method = if inner.baseline.split {
            "bands"
        } else {
            "percentile"
        };

        inner.stats.expire(now);
        let stats = inner.stats.clone();
        let enabled = self.is_enabled();
        let mut top_ports = Vec::with_capacity(self.config.stock);
        let ports = &inner.ports;
        let mut add_port = |port, status| {
            let Some(rec) = ports
                .measured
                .get(&port)
                .filter(|r| r.is_good(ports.epoch, now))
            else {
                return;
            };
            let hold_until = rec.hold_until(ports.epoch);
            top_ports.push(EcmpPortEntrySnapshot {
                port,
                rtt_ms: round_ms(us_to_ms(rec.rtt_us)),
                status,
                // Derived from the port's monotonic measurement age to keep
                // `CompactPortRecord` compact without storing a per-port wall clock.
                measured_at: mono_to_unix(
                    rec.measured_at(ports.epoch),
                    now,
                    now_u,
                ),
                cooldown_remaining_secs: (hold_until - now).max(0),
            });
        };
        let available = inner.available_ports(&self.guard, &mut add_port);
        let next_probe_at = if enabled {
            planner::next_schedule_at(&inner, available, &self.config, now)
                .map(|ts| mono_to_unix(ts, now, now_u))
                .unwrap_or(0)
        } else {
            0
        };

        for &(_, port) in &ports.cooling_good {
            add_port(port, "cooling");
        }
        for &port in &ports.in_use {
            add_port(port, "in_use");
        }
        for &port in &ports.reserved {
            add_port(port, "probing");
        }
        let state = inner.compute_state(&self.config, enabled, now);
        let scope = inner.scope.clone();
        let pause_reason = (enabled && inner.schedule.is_paused(now))
            .then(|| "probe_failures".to_owned());
        let in_use = inner.ports.in_use.len();
        let stock = inner.ports.qualified_count(now);
        let candidates = inner.ports.waiting_retest.len();
        let pending_probes = inner.batch.queue.len() + inner.batch.inflight;
        let batch_count = inner.batch.count;
        // Wall-clock Unix timestamp captured when the last batch completed.
        let last_measured_at = inner.schedule.last_measured_at;
        drop(inner);
        let counters = self.counters.snapshot();

        let gain_ms = stats.measured_gain_ms();
        let estimated_gain_ms = if gain_ms.is_none() {
            stats.pool_gain_ms(&top_ports)
        } else {
            None
        };
        let business = stats.business.report(cut);
        let explore = stats.explore.report(cut);
        let p95_gain_ms = explore.p95_gain(&business);
        top_ports.sort_by(|a, b| a.rtt_ms.total_cmp(&b.rtt_ms));
        top_ports.truncate(TOP_PORTS_SNAPSHOT_LIMIT);

        EcmpTargetSnapshot {
            id,
            name: self.name.clone(),
            provider,
            server: self.server.clone(),
            port: self.port,
            transport: self.config.plan.transport.as_str(),
            resolved_addr: scope.as_ref().map(|s| s.dst_addr.to_string()),
            local_ip: scope.as_ref().map(|s| s.local_ip.to_string()),
            iface: scope.as_ref().and_then(|s| s.iface_name().map(str::to_owned)),
            mode: self.config.mode.as_str(),
            strategy: self.config.strategy.as_str(),
            ip_version: self.config.ip_version.as_str(),
            disable_ipv6_autoflowlabel: self.config.disable_ipv6_autoflowlabel,
            enabled,
            selected: self.is_selected(),
            state,
            pause_reason,
            method,
            boundary_ms: round_ms(cut),
            stock_target: self.config.stock,
            stock,
            available,
            cooling,
            in_use,
            candidates,
            pending_probes,
            batch_count,
            preferred_attempted: counters.preferred_attempted(),
            issued: counters.issued,
            preferred_failed: counters.preferred_failed,
            fallback_empty: counters.fallback_empty,
            fallback_inactive: counters.fallback_inactive,
            fallback_bind_error: counters.fallback_bind_error,
            fallback_connect_error: counters.fallback_connect_error,
            checked: stats.checked,
            kept: stats.kept,
            gain_ms,
            estimated_gain_ms,
            p95_gain_ms,
            last_measured_at,
            next_probe_at,
            port_range: self.config.port_range.format_range(),
            stats: EcmpTargetStatsSnapshot {
                business,
                ordinary: stats.ordinary.report(cut),
                recent_tfo_fallback: stats.last_tfo_fallback.is_some(),
                recheck: stats.recheck.report(cut),
                explore,
            },
            top_ports,
        }
    }

    fn disabled_proxy_summary(&self) -> EcmpProxySummary {
        EcmpProxySummary {
            enabled: false,
            mode: self.config.mode.as_str(),
            state: "disabled",
            method: "percentile",
            available: 0,
            cooling: 0,
            in_use: 0,
            issued: 0,
            fallback: 0,
            boundary_ms: 0.0,
            gain_ms: None,
        }
    }

    /// Lightweight summary for proxy cards (`GET /proxies`). Reads directly from
    /// the target mutex without scanning historical records, sorting RTTs or allocating.
    pub fn proxy_summary(&self) -> EcmpProxySummary {
        if !self.is_enabled() {
            return self.disabled_proxy_summary();
        }
        let now = now_mono();
        let mut inner = self.inner.lock();
        if !self.is_enabled() {
            return self.disabled_proxy_summary();
        }
        inner.ports.drain_expired_cooling(now);
        inner.stats.expire(now);
        let available = inner.available_ports(&self.guard, |_, _| {});
        let cooling = inner.ports.cooling_good.len();
        let counters = self.counters.snapshot();
        EcmpProxySummary {
            enabled: true,
            mode: self.config.mode.as_str(),
            state: inner.compute_state(&self.config, true, now),
            method: if inner.baseline.split {
                "bands"
            } else {
                "percentile"
            },
            available,
            cooling,
            in_use: inner.ports.in_use.len(),
            issued: counters.issued,
            fallback: counters.total_fallback(),
            boundary_ms: round_ms(inner.baseline.cut),
            gain_ms: inner.stats.measured_gain_ms(),
        }
    }
}
