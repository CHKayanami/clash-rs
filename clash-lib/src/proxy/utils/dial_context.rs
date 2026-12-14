//! Recursion guards and UDP association context for named outbound dials.
use super::dialer_route::{self, WeakRoute};
use crate::proxy::{OutboundNode, WeakOutboundNode};
use std::{future::Future, io, iter::successors, sync::{Arc, Weak}};

// Weak handles preserve allocation identity without retaining handler resources
// or forming cycles through cached transport factories.
type DialerPath = Option<Arc<PathEntry>>;

#[derive(Debug, Clone)]
struct PathEntry {
    target: WeakOutboundNode,
    name: Arc<str>,
    parent: DialerPath,
    depth: usize,
}

impl PartialEq for PathEntry {
    fn eq(&self, other: &Self) -> bool {
        self.depth == other.depth && self.target.ptr_eq(&other.target)
            && self.parent == other.parent
    }
}

impl Eq for PathEntry {}

/// The only state captured by deferred dials and their pool keys. Neither
/// logical flow traces nor strong references to pinned routes escape the task.
#[derive(Clone, Debug, Default)]
pub(crate) struct DialContext {
    ancestry: DialerPath,
    route: Option<WeakRoute>,
}

impl PartialEq for DialContext {
    fn eq(&self, other: &Self) -> bool {
        self.ancestry == other.ancestry
            && self.route.as_ref().map(Weak::as_ptr) == other.route.as_ref().map(Weak::as_ptr)
    }
}

impl Eq for DialContext {}

impl DialContext {
    pub(super) fn capture(&self) -> Self {
        Self {
            ancestry: self.capture_path(),
            route: dialer_route::capture().or_else(|| self.route.clone()),
        }
    }

    pub(super) async fn with_route<T>(
        &self, future: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        dialer_route::scoped(self.route.as_ref(), future).await
    }

    fn capture_path(&self) -> DialerPath {
        DIALER_PATH.try_with(|entry| Some(Arc::new(entry.clone())))
            .unwrap_or_else(|_| self.ancestry.clone())
    }

    pub(super) async fn enter<T>(
        &self,
        name: &Arc<str>,
        handler: &OutboundNode,
        future: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        let parent = self.capture_path();
        let target = handler.downgrade();
        let depth = parent.as_ref().map_or(1, |entry| entry.depth + 1);
        let ancestors = || successors(parent.as_deref(), |entry| entry.parent.as_deref());
        if depth > 64 || ancestors().any(|entry| entry.target.ptr_eq(&target)) {
            let mut names: Vec<_> = ancestors().map(|entry| entry.name.as_ref()).collect();
            names.reverse();
            return Err(io::Error::other(format!(
                "cyclic or too deep dialer-proxy path: {names:?} -> {}", name
            )));
        }
        let path = PathEntry { target, name: name.clone(), parent, depth };
        DIALER_PATH.scope(path, future).await
    }

    pub(crate) fn can_keep_idle(&self) -> bool {
        // A different UDP association can never match this key. Also drop
        // factories whose captured provider nodes have already retired.
        self.route.is_none() && successors(self.ancestry.as_deref(), |entry| {
            entry.parent.as_deref()
        }).all(|entry| entry.target.is_alive())
    }
}

tokio::task_local! {
    // A single named hop stays inline in the existing dial future.
    static DIALER_PATH: PathEntry;
}
