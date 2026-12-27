//! Shared per-membership health handle cache and atomic version tracking for
//! health-driven proxy groups (`UrlTest` and `Fallback`).

#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::{
    Arc, Weak,
    atomic::{AtomicU64, Ordering},
};

use arc_swap::{ArcSwapOption, Guard};

use crate::{
    app::remote_content_manager::{HealthInterest, ProxyHealthHandle, ProxyManager},
    proxy::{OutboundNode, RouteChange, utils::provider_helper::MemberUrls},
};

pub(crate) struct GroupHealthSnapshot<S> {
    /// Weak ref ensures a stale cache never pins superseded provider snapshots
    /// or retired protocol handlers while reserving the allocation address so
    /// pointer equality with a live `Arc` cannot suffer ABA reuse.
    snapshot: Weak<Vec<OutboundNode>>,
    urls: MemberUrls,
    handles: Vec<ProxyHealthHandle>,
    /// Incremented only when one of `handles` changes according to the group's
    /// `HealthInterest`, so unrelated probes never invalidate this group.
    member_version: Arc<AtomicU64>,
    selection: ArcSwapOption<S>,
}

impl<S> GroupHealthSnapshot<S> {
    pub(crate) fn matches(
        &self,
        proxies: &Arc<Vec<OutboundNode>>,
        urls: &MemberUrls,
    ) -> bool {
        self.snapshot.as_ptr() == Arc::as_ptr(proxies) && self.urls.ptr_eq(urls)
    }

    pub(crate) fn is_live(&self) -> bool {
        self.snapshot.strong_count() > 0
    }

    pub(crate) fn health_version(&self) -> u64 {
        self.member_version.load(Ordering::Acquire)
    }

    pub(crate) fn handles(&self) -> &[ProxyHealthHandle] {
        &self.handles
    }

    pub(crate) fn selection(&self) -> &ArcSwapOption<S> {
        &self.selection
    }
}

pub(crate) struct GroupHealthCache<S> {
    cached: ArcSwapOption<GroupHealthSnapshot<S>>,
    interest: HealthInterest,
    #[cfg(test)]
    snapshot_builds: AtomicUsize,
}

impl<S> GroupHealthCache<S> {
    pub(crate) fn new(interest: HealthInterest) -> Self {
        Self {
            cached: ArcSwapOption::empty(),
            interest,
            #[cfg(test)]
            snapshot_builds: AtomicUsize::new(0),
        }
    }

    pub(crate) fn load(&self) -> Guard<Option<Arc<GroupHealthSnapshot<S>>>> {
        self.cached.load()
    }

    pub(crate) fn invalidate_stale_cache(&self) {
        if self
            .cached
            .load()
            .as_deref()
            .is_some_and(|cache| !cache.is_live())
        {
            self.cached.store(None);
        }
    }

    pub(crate) fn get_or_build(
        &self,
        proxies: &Arc<Vec<OutboundNode>>,
        urls: &MemberUrls,
        fallback_url: Option<&str>,
        proxy_manager: &ProxyManager,
        allow_replace_live: bool,
    ) -> Arc<GroupHealthSnapshot<S>> {
        if let Some(cached) = self.cached.load_full()
            && cached.matches(proxies, urls)
        {
            return cached;
        }

        #[cfg(test)]
        self.snapshot_builds.fetch_add(1, Ordering::Relaxed);

        let member_version = Arc::new(AtomicU64::new(0));
        let weak_version = Arc::downgrade(&member_version);
        let handles: Vec<ProxyHealthHandle> = proxies
            .iter()
            .enumerate()
            .map(|(index, proxy)| {
                let handle = proxy_manager
                    .health_handle_for(proxy, urls.url_at(index, fallback_url));
                handle.register_version(self.interest, weak_version.clone());
                handle
            })
            .collect();
        let built = Arc::new(GroupHealthSnapshot {
            snapshot: Arc::downgrade(proxies),
            urls: urls.clone(),
            handles,
            member_version,
            selection: ArcSwapOption::empty(),
        });

        self.cached.rcu(|current| {
            if let Some(existing) = current
                && existing.matches(proxies, urls)
            {
                return Some(existing.clone());
            }
            if !allow_replace_live
                && let Some(existing) = current
                && existing.is_live()
            {
                return Some(existing.clone());
            }
            Some(built.clone())
        });

        if let Some(current) = self.cached.load_full()
            && current.matches(proxies, urls)
        {
            current
        } else {
            built
        }
    }

    pub(crate) fn route_changes_from(
        &self,
        proxies: &Arc<Vec<OutboundNode>>,
        urls: &MemberUrls,
        fallback_url: Option<&str>,
        proxy_manager: &ProxyManager,
        sources: &mut Vec<RouteChange>,
    ) {
        let cache =
            self.get_or_build(proxies, urls, fallback_url, proxy_manager, false);
        let delay = matches!(self.interest, HealthInterest::AliveOrDelay);
        sources.extend(
            cache
                .handles()
                .iter()
                .map(|handle| handle.route_changes(delay)),
        );
    }

    #[cfg(test)]
    pub(crate) fn snapshot_builds(&self) -> usize {
        self.snapshot_builds.load(Ordering::Relaxed)
    }
}
