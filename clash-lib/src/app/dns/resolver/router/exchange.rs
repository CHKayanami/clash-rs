use std::net;
use std::sync::Arc;

use anyhow::anyhow;
use tracing::{debug, trace, warn};

use crate::app::dns::ClashResolver;
use crate::app::dns::query::{QType, QueryContext};
use crate::app::dns::response::{
    RenderedResponse, build_dns_nodata, build_dns_nxdomain, build_dns_refused,
};

use super::config::RejectCode;
use super::routing::{
    CompiledRequestAction, CompiledResponseAction, DnsRouter, UpstreamId,
};
use super::transport::{ExchangeResult, Transport};
use super::RouterResolver;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Target {
    Missing,
    Upstream(UpstreamId),
    Fallback,
}

#[derive(Clone, Copy)]
pub(super) struct ResponsePolicyState {
    pub(super) fake_ip_upstream: Option<UpstreamId>,
    pub(super) real_target: Target,
}

#[derive(Clone, Copy)]
pub(super) struct RefreshInterest(u8);

impl RefreshInterest {
    pub(super) const DIRECT: Self = Self(1);
    const REAL: Self = Self(2);
    const ENHANCED: Self = Self(4);

    fn initial(enhanced: bool) -> Self {
        if enhanced { Self::ENHANCED } else { Self::REAL }
    }

    pub(super) fn flags(self) -> u8 {
        self.0
    }

    pub(super) fn from_flags(flags: u8) -> Self {
        Self(flags)
    }

    fn contains(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

impl ResponsePolicyState {
    fn resolve_target(&self, id: UpstreamId, enhanced: bool) -> Target {
        if !enhanced && self.fake_ip_upstream == Some(id) {
            self.real_target
        } else {
            Target::Upstream(id)
        }
    }

    // Each initial caller contributes one mode. A refresh may serve both.
    fn evaluate(
        &self,
        action: CompiledResponseAction,
        current: Target,
        interest: RefreshInterest,
    ) -> ResponseOutcome {
        match action {
            CompiledResponseAction::Accept => ResponseOutcome::Accept,
            CompiledResponseAction::Reject => ResponseOutcome::Reject,
            CompiledResponseAction::Requery(id) => {
                let mut target = Target::Missing;
                for enhanced in [false, true] {
                    if interest.contains(RefreshInterest::initial(enhanced)) {
                        target = self.resolve_target(id, enhanced);
                        if target == current {
                            return ResponseOutcome::Accept;
                        }
                    }
                }
                ResponseOutcome::Requery(id, target)
            }
        }
    }
}

enum ResponseOutcome {
    Accept,
    Reject,
    Requery(UpstreamId, Target),
}

impl Target {
    fn id(self) -> Option<UpstreamId> {
        match self {
            Self::Upstream(id) => Some(id),
            Self::Fallback | Self::Missing => None,
        }
    }
}

enum RefreshPolicy {
    Direct,
    Initial {
        router: Arc<DnsRouter>,
        state: ResponsePolicyState,
        current: Target,
    },
}

impl RouterResolver {
    fn select_transport(&self, target: Target) -> Option<&Transport> {
        match target {
            Target::Upstream(id) => Some(&self.upstreams[id.0]),
            Target::Fallback => self.real_fallback.as_ref(),
            Target::Missing => None,
        }
    }

    fn schedule_refresh(&self, current: Option<Target>, result: &mut ExchangeResult) {
        let Some(ticket) = result.refresh_ticket.take() else {
            return;
        };
        let policy = match current {
            Some(current) => RefreshPolicy::Initial {
                router: Arc::clone(&self.router),
                state: self.response_policy,
                current,
            },
            None => RefreshPolicy::Direct,
        };
        let notifier = self.notifier.clone();
        self.pool.spawn_refresh(async move {
            let qname = ticket.query().qdomain_arc().unwrap_or_default();
            let qtype = ticket.query().qtype().unwrap_or(QType::A);
            let Ok(refreshed) = ticket.run().await else {
                return;
            };
            // Proxy DNS and final requery targets accept without another rule pass.
            if let RefreshPolicy::Initial { router, state, current } = policy
                && !refreshed.interest.contains(RefreshInterest::DIRECT)
            {
                let action = router.route_response_id(
                    current.id(),
                    &qname,
                    qtype,
                    refreshed.template.rcode(),
                    refreshed.template.answer_ips_slice(),
                );
                if !matches!(
                    state.evaluate(action, current, refreshed.interest),
                    ResponseOutcome::Accept
                ) {
                    return;
                }
            }
            notifier.notify_template(&qname, &refreshed.template, refreshed.ttl);
        });
    }

    pub(super) async fn exchange_query(
        &self,
        query: &QueryContext,
        source_ip: Option<net::IpAddr>,
        enhanced: bool,
    ) -> anyhow::Result<RenderedResponse> {
        let message = query.wire();

        let qname = query.qdomain().unwrap_or_default();
        let qtype = query.qtype().unwrap_or(QType::A);

        trace!(domain = qname, ?qtype, "DNS query received");

        // AAAA asked for while IPv6 is globally disabled: answer NODATA (NoError + zero answers)
        if qtype == QType::AAAA && !self.ipv6() {
            debug!(domain = qname, "AAAA query while IPv6 disabled, returning NODATA");
            return Ok(RenderedResponse::empty(build_dns_nodata(message)));
        }

        // Empty domain / DNS root ('.') has no A or AAAA records.
        // Return NODATA immediately without allocating Fake-IP or querying upstream.
        if qname.is_empty() && (qtype == QType::A || qtype == QType::AAAA) {
            debug!(domain = qname, ?qtype, "DNS root/empty domain A/AAAA query, returning NODATA");
            return Ok(RenderedResponse::empty(build_dns_nodata(message)));
        }

        // 1. 优先匹配 Hosts 静态映射（最快路径：纯内存直出，零网络与零开销）
        if let Some(hosts) = &self.hosts
            && let Some(resp) = hosts.make_response(query, self.ipv6())
        {
            debug!(domain = qname, ?qtype, "matched hosts snapshot");
            return Ok(resp);
        }

        // 2. 检查节点域名直连解析通道 (proxy-server-nameserver)
        if let Some(proxy_dns) = &self.proxy_server_dns
            && proxy_dns.domains.matches(qname)
        {
            debug!(
                domain = qname,
                ?qtype,
                "using proxy-server-nameserver for proxy node domain"
            );
            match proxy_dns.transport.exchange(query, RefreshInterest::DIRECT).await {
                Ok(mut res) => {
                    self.schedule_refresh(None, &mut res);
                    res.notify_if_accepted(&self.notifier, qname);
                    return Ok(res.into());
                }
                Err(err) => {
                    debug!(
                        domain = qname,
                        ?qtype,
                        "proxy-server-nameserver query failed, falling back to request routing: {err}"
                    );
                }
            }
        }

        // 3. 执行 Request 路由
        let initial_id = match self.router.route_request_id(qname, qtype, source_ip) {
            CompiledRequestAction::Reject(code) => {
                debug!(domain = qname, ?qtype, ?code, "request rejected by rule");
                let resp = match code {
                    RejectCode::Nodata => build_dns_nodata(message),
                    RejectCode::Nxdomain => build_dns_nxdomain(message),
                    RejectCode::Refused => build_dns_refused(message),
                };
                return Ok(RenderedResponse::empty(resp));
            }
            CompiledRequestAction::Route(id) => id,
        };

        let current = self.response_policy.resolve_target(initial_id, enhanced);
        let transport = self
            .select_transport(current)
            .ok_or_else(|| anyhow!("no real DNS upstream configured"))?;
        let interest = RefreshInterest::initial(enhanced);
        let current_tag = transport.tag();

        debug!(
            domain = qname,
            ?qtype,
            upstream = %current_tag,
            upstream_type = ?transport.upstream_type(),
            "dispatching query to upstream"
        );

        // 4. 执行初次上游查询（若为 CachedTransport，其内部自治命中 Cache / Singleflight 并发收敛）
        let mut exchange_res = transport.exchange(query, interest).await?;

        // Fake-IP 上游自动跳过后续缓存刷新与 Response 防污染检查，直接返回
        if transport.is_fake_ip() {
            return Ok(exchange_res.into());
        }

        // 如果底层命中了 Stale 缓存且作为 Leader 获得了刷新凭证，由顶层调度异步刷新！
        self.schedule_refresh(Some(current), &mut exchange_res);

        // Apply response rules once, even when the target is itself stale.
        let answer_ips = exchange_res.policy_ips();
        let action = self.router.route_response_id(
            current.id(), qname, qtype, exchange_res.rcode, answer_ips,
        );
        match self.response_policy.evaluate(action, current, interest) {
            ResponseOutcome::Accept => {}
            ResponseOutcome::Reject => {
                debug!(domain = qname, from = %current_tag, ?answer_ips, "response rejected by rule");
                return Ok(RenderedResponse::empty(build_dns_nodata(message)));
            }
            ResponseOutcome::Requery(next_id, target) => {
                let next_tag = self.router.upstream_tag(next_id);
                let Some(next_transport) = self.select_transport(target) else {
                    warn!(target = %next_tag, "target upstream for requery not found");
                    return Ok(RenderedResponse::empty(build_dns_nodata(message)));
                };
                debug!(
                    domain = qname,
                    from = %current_tag,
                    target = %next_tag,
                    polluted_ips = ?answer_ips,
                    "re-querying DNS upstream due to response rule"
                );
                match next_transport.exchange(query, RefreshInterest::DIRECT).await {
                    Ok(new_res) => {
                        debug!(
                            domain = qname,
                            target = %next_tag,
                            "DNS requery succeeded"
                        );
                        exchange_res = new_res;
                        self.schedule_refresh(None, &mut exchange_res);
                    }
                    Err(err) => {
                        warn!(
                            domain = qname,
                            target = %next_tag,
                            "DNS requery failed: {err}"
                        );
                        return Ok(RenderedResponse::empty(build_dns_nodata(message)));
                    }
                }
            }
        }

        exchange_res.notify_if_accepted(&self.notifier, qname);
        Ok(exchange_res.into())
    }
}
