//! Common connection executor for selection policies. Group implementations
//! never dial a protocol; nested groups are walked with an explicit stack.

use super::{group::{ProxyGroup, WeakProxyGroup, UdpPolicy}, ProtocolOutbound, WeakProtocolOutbound};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    proxy::{
        AnyOutboundDatagram, AnyStream,
        OutboundType,
    },
    session::Session,
};
use erased_serde::Serialize;
use super::utils::{dial_trace, dialer_route};
use futures::future::BoxFuture;
use tokio::time::sleep;
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    hash::{BuildHasher, RandomState},
    io,
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

pub(crate) trait DatagramConnector: Sync {
    type Datagram: Send;
    fn connect<'a>(&'a self, handler: &'a ProtocolOutbound, sess: &'a Session,
        resolver: ThreadSafeDNSResolver,
    ) -> BoxFuture<'a, io::Result<Self::Datagram>>;
}

/// Execute a leaf operation using the common nested group and retry policy.
pub(crate) trait ProtocolOperation: Send + Sync {
    type Output: Send;
    fn execute<'a>(&'a self, handler: &'a ProtocolOutbound, sess: &'a Session)
        -> impl Future<Output = io::Result<Self::Output>> + Send + 'a;
}

struct StreamOperation {
    resolver: ThreadSafeDNSResolver,
}

impl ProtocolOperation for StreamOperation {
    type Output = AnyStream;
    fn execute<'a>(&'a self, handler: &'a ProtocolOutbound, sess: &'a Session)
        -> impl Future<Output = io::Result<Self::Output>> + Send + 'a
    {
        handler.connect_stream(sess, self.resolver.clone())
    }
}

struct DatagramOperation<'a, C> {
    connector: &'a C,
    resolver: ThreadSafeDNSResolver,
}

impl<C: DatagramConnector> ProtocolOperation for DatagramOperation<'_, C> {
    type Output = C::Datagram;
    fn execute<'a>(&'a self, handler: &'a ProtocolOutbound, sess: &'a Session)
        -> impl Future<Output = io::Result<Self::Output>> + Send + 'a
    {
        self.connector.connect(handler, sess, self.resolver.clone())
    }
}

struct PhysicalDatagramConnector;
impl DatagramConnector for PhysicalDatagramConnector {
    type Datagram = AnyOutboundDatagram;
    fn connect<'a>(&'a self, handler: &'a ProtocolOutbound, sess: &'a Session,
        resolver: ThreadSafeDNSResolver,
    ) -> BoxFuture<'a, io::Result<Self::Datagram>> {
        handler.connect_datagram(sess, resolver)
    }
}

/// Registry node: selection policies and protocol dialers have separate contracts.
/// Cloning a node shares the handler and its optional provider metadata.
#[derive(Debug, Clone)]
pub enum OutboundNode {
    Protocol(ProtocolOutbound),
    Group(ProxyGroup),
}

#[derive(Debug, Clone)]
pub enum WeakOutboundNode {
    Protocol(WeakProtocolOutbound),
    Group(WeakProxyGroup),
}

impl WeakOutboundNode {
    pub fn ptr_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Protocol(a), Self::Protocol(b)) => a.ptr_eq(b),
            (Self::Group(a), Self::Group(b)) => a.ptr_eq(b),
            _ => false,
        }
    }

    pub fn identity(&self) -> usize {
        match self {
            Self::Protocol(handler) => handler.identity(),
            Self::Group(group) => group.identity(),
        }
    }

    pub fn is_alive(&self) -> bool {
        match self {
            Self::Protocol(handler) => handler.is_alive(),
            Self::Group(group) => group.is_alive(),
        }
    }

    pub fn upgrade(&self) -> Option<OutboundNode> {
        match self {
            Self::Protocol(handler) => handler.upgrade().map(OutboundNode::Protocol),
            Self::Group(group) => group.upgrade().map(OutboundNode::Group),
        }
    }
}

impl OutboundNode {
    pub fn protocol<T>(handler: Arc<T>) -> Self where ProtocolOutbound: From<Arc<T>> { Self::Protocol(handler.into()) }
    pub fn group<T>(group: Arc<T>) -> Self where ProxyGroup: From<Arc<T>> { Self::Group(group.into()) }

    pub(crate) fn attach_provider(nodes: &mut [Self], name: &str) {
        let provider: Arc<str> = Arc::from(name);
        for node in nodes {
            if let Self::Protocol(handler) = node {
                handler.attach_provider(&provider);
            }
        }
    }

    pub(crate) fn provider_name(&self) -> &str {
        match self {
            Self::Protocol(handler) => handler.provider_name(),
            Self::Group(_) => "",
        }
    }

    pub(crate) fn api_id(&self) -> String {
        // Share one seed across API endpoints without exposing the Arc address.
        static HASHER: LazyLock<RandomState> = LazyLock::new(RandomState::new);
        format!("{:016x}", HASHER.hash_one(self.identity()))
    }

    pub(crate) fn stats_key(&self) -> &str {
        match self {
            Self::Protocol(handler) => handler.stats_key(),
            Self::Group(group) => group.name(),
        }
    }

    pub fn identity(&self) -> usize {
        match self {
            Self::Protocol(handler) => handler.identity(),
            Self::Group(group) => group.identity(),
        }
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Protocol(a), Self::Protocol(b)) => a.identity() == b.identity(),
            (Self::Group(a), Self::Group(b)) => a.identity() == b.identity(),
            _ => false,
        }
    }

    pub fn downgrade(&self) -> WeakOutboundNode {
        match self {
            Self::Protocol(handler) => WeakOutboundNode::Protocol(handler.downgrade()),
            Self::Group(group) => WeakOutboundNode::Group(group.downgrade()),
        }
    }

    pub fn name(&self) -> &str {
        match self { Self::Protocol(handler) => handler.name(), Self::Group(group) => group.name() }
    }
    pub fn proto(&self) -> OutboundType {
        match self { Self::Protocol(handler) => handler.proto(), Self::Group(group) => group.proto() }
    }
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn effective_outbound_type(&self) -> OutboundType {
        let mut node = self.clone();
        let mut visited = [0usize; 64];
        for depth in 0..64 {
            let id = node.identity();
            if visited[..depth].contains(&id) {
                return node.proto();
            }
            visited[depth] = id;
            match &node {
                Self::Protocol(handler) => return handler.proto(),
                Self::Group(group) => {
                    if !group.stable_selection() {
                        return group.proto();
                    }
                    match group.peek_stable_selected() {
                        Some(selected) => node = selected,
                        None => return group.proto(),
                    }
                }
            }
        }
        node.proto()
    }

    pub fn server_name(&self) -> Option<&str> {
        match self { Self::Protocol(handler) => handler.server_name(), Self::Group(_) => None }
    }
    pub fn support_dialer(&self) -> Option<&str> {
        match self { Self::Protocol(handler) => handler.support_dialer(), Self::Group(_) => None }
    }
    pub fn dialer_dependency(&self) -> Option<OutboundNode> {
        match self { Self::Protocol(handler) => handler.dialer_dependency(), Self::Group(_) => None }
    }
    pub fn ecmp_target(&self) -> Option<&Arc<crate::app::ecmp::EcmpTarget>> {
        self.as_protocol()
            .and_then(|handler| handler.dialer_connector())
            .and_then(|connector| connector.ecmp_target())
    }
    pub fn ecmp_summary(&self) -> Option<crate::app::ecmp::EcmpProxySummary> {
        self.ecmp_target().map(|target| target.proxy_summary())
    }
    pub fn set_keep_idle(&self, keep: bool) {
        if let Self::Protocol(handler) = self {
            handler.set_keep_idle(keep);
        }
    }
    pub fn prune_stale_idle_connections(&self) {
        if let Self::Protocol(handler) = self {
            handler.prune_stale_idle_connections();
        }
    }
    // Explicit idle eviction is exercised by the mux lifecycle tests.
    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) fn close_idle_connections(&self) {
        if let Self::Protocol(handler) = self {
            handler.close_idle_connections();
        }
    }
    pub fn as_group(&self) -> Option<&ProxyGroup> {
        match self { Self::Group(group) => Some(group), Self::Protocol(_) => None }
    }
    pub fn as_protocol(&self) -> Option<&ProtocolOutbound> {
        match self { Self::Protocol(handler) => Some(handler), Self::Group(_) => None }
    }
    pub async fn as_map(&self) -> HashMap<String, Box<dyn Serialize + Send>> {
        match self { Self::Protocol(handler) => handler.as_map().await, Self::Group(group) => group.as_map().await }
    }

    /// Iterative capability inspection preserves group policies and rejects cycles.
    pub async fn support_udp(&self) -> bool {
        if let Self::Protocol(handler) = self { return handler.support_udp(); }
        let mut node = self.clone();
        let mut visited = [0; 64];
        for depth in 0..64 {
            let id = node.identity();
            if visited[..depth].contains(&id) { return false; }
            visited[depth] = id;
            match &node {
                Self::Protocol(handler) => return handler.support_udp(),
                Self::Group(group) => match group.udp_policy() {
                    UdpPolicy::Enabled => return true,
                    UdpPolicy::Disabled => return false,
                    UdpPolicy::Selected => match group.get_active_proxy().await {
                        Some(selected) => node = selected,
                        None => return false,
                    },
                },
            }
        }
        false
    }
    pub(crate) async fn prepare_stream<'a>(
        &'a self, sess: &'a Session,
    ) -> io::Result<PreparedOutbound<'a>> {
        let route = match self {
            Self::Protocol(handler) => PreparedRoute::Protocol(handler),
            Self::Group(group) => {
                let mut execution = GroupExecution::new(group, sess, false);
                execution.select_next(sess).await?;
                PreparedRoute::Group(execution, Some(Instant::now()))
            }
        };
        Ok(PreparedOutbound { sess, route })
    }

    pub(crate) fn prepare_datagram<'a>(
        &'a self, sess: &'a Session,
    ) -> io::Result<PreparedOutbound<'a>> {
        let route = match self {
            Self::Protocol(handler) => PreparedRoute::Protocol(handler),
            Self::Group(group) => {
                let mut execution = GroupExecution::new(group, sess, true);
                execution.select_single(sess)?;
                PreparedRoute::Group(execution, None)
            }
        };
        Ok(PreparedOutbound { sess, route })
    }

    pub fn connect_stream<'a>(
        &'a self, sess: &'a Session, resolver: ThreadSafeDNSResolver,
    ) -> impl Future<Output = io::Result<AnyStream>> + Send + 'a {
        async move {
            match self {
                Self::Protocol(handler) => handler.connect_stream(sess, resolver).await,
                Self::Group(group) => {
                    execute(group, sess, StreamOperation { resolver }).await
                }
            }
        }
    }

    pub fn connect_datagram<'a>(
        &'a self, sess: &'a Session, resolver: ThreadSafeDNSResolver,
    ) -> impl Future<Output = io::Result<AnyOutboundDatagram>> + Send + 'a {
        async move {
            match self {
                Self::Protocol(handler) => handler.connect_datagram(sess, resolver).await,
                Self::Group(group) => {
                    let mut execution = GroupExecution::new(group, sess, true);
                    execution.select_single(sess)?;
                    let operation = DatagramOperation {
                        connector: &PhysicalDatagramConnector, resolver,
                    };
                    execution.execute_single(sess, &operation).await
                }
            }
        }
    }

    pub(crate) fn execute_protocol<'a, O: ProtocolOperation + 'a>(
        &'a self, sess: &'a Session, operation: O,
    ) -> impl Future<Output = io::Result<O::Output>> + Send + 'a {
        async move {
            match self {
                Self::Protocol(handler) => operation.execute(handler, sess).await,
                Self::Group(group) => execute(group, sess, operation).await,
            }
        }
    }
}

enum Policy<'a> {
    Root(&'a ProxyGroup),
    Nested(OutboundNode),
}

impl Policy<'_> {
    fn group(&self) -> &ProxyGroup {
        match self {
            Self::Root(group) => *group,
            Self::Nested(handler) => handler.as_group().expect("selected group"),
        }
    }
}

// Only multi-attempt policies allocate a Box to keep retry state out of
// the common inline frame. HashSet buckets are allocated on the first retry.
struct RetryState {
    excluded: HashSet<usize>,
    attempt: u32,
    limit: u32,
    checkpoint: dial_trace::Checkpoint,
}

struct Frame<'a> {
    policy: Policy<'a>,
    retry: Option<Box<RetryState>>,
    selected: Option<OutboundNode>,
    started: Option<Instant>,
}

impl<'a> Frame<'a> {
    fn new(policy: Policy<'a>, sess: &Session, single_attempt: bool) -> Self {
        let limit = if single_attempt { 1 } else { policy.group().attempts(sess) };
        let retry = (limit > 1).then(|| Box::new(RetryState {
            excluded: HashSet::new(),
            attempt: 1,
            limit,
            checkpoint: dial_trace::Checkpoint::capture(&sess.proxy_chain),
        }));
        Self { policy, retry, selected: None, started: None }
    }
}

/// Keep the common single-group frame inline; nested groups allocate on demand.
struct Frames<'a> {
    root: Option<Frame<'a>>,
    nested: Vec<Frame<'a>>,
}

impl<'a> Frames<'a> {
    fn new(root: Frame<'a>) -> Self { Self { root: Some(root), nested: Vec::new() } }
    fn last_mut(&mut self) -> Option<&mut Frame<'a>> {
        if self.nested.is_empty() { self.root.as_mut() } else { self.nested.last_mut() }
    }
    fn len(&self) -> usize { usize::from(self.root.is_some()) + self.nested.len() }
    fn iter(&self) -> impl Iterator<Item = &Frame<'a>> { self.root.iter().chain(self.nested.iter()) }
    fn push(&mut self, frame: Frame<'a>) { self.nested.push(frame); }
    fn pop(&mut self) {
        if self.nested.is_empty() { self.root.take(); } else { self.nested.pop(); }
    }
}

/// Owns the first selection and the state required to retry it. Holding a
/// prepared outbound does not open a stream or a datagram association.
pub(crate) struct PreparedOutbound<'a> {
    sess: &'a Session,
    route: PreparedRoute<'a>,
}

enum PreparedRoute<'a> {
    Protocol(&'a ProtocolOutbound),
    Group(GroupExecution<'a>, Option<Instant>),
}

impl<'a> PreparedOutbound<'a> {
    pub(crate) fn first_outbound(&self) -> &ProtocolOutbound {
        match &self.route {
            PreparedRoute::Protocol(handler) => handler,
            PreparedRoute::Group(execution, _) => execution.leaf(),
        }
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn is_stable_direct(&self) -> bool {
        if self.first_outbound().proto() != OutboundType::Direct
            || self.has_pinned_route()
        {
            return false;
        }
        match &self.route {
            PreparedRoute::Protocol(_) => true,
            PreparedRoute::Group(execution, _) => {
                // Read the path already chosen for this attempt.
                execution.frames.iter().all(|frame| {
                    frame.policy.group().stable_selection()
                })
            }
        }
    }

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub(crate) fn has_pinned_route(&self) -> bool {
        match &self.route {
            PreparedRoute::Protocol(_) => false,
            PreparedRoute::Group(execution, _) => execution.route.is_some(),
        }
    }

    pub(crate) async fn connect_stream(
        mut self, resolver: ThreadSafeDNSResolver,
    ) -> io::Result<AnyStream> {
        match &mut self.route {
            PreparedRoute::Protocol(handler) => {
                handler.connect_stream(self.sess, resolver).await
            }
            PreparedRoute::Group(execution, ready_at) => {
                // Caller work between prepare and connect is outside attempt timing.
                let pause = ready_at.expect("prepared stream timing").elapsed();
                let frames = &mut execution.frames;
                for frame in frames.root.iter_mut().chain(&mut frames.nested) {
                    if let Some(started) = &mut frame.started {
                        *started += pause;
                    }
                }
                execution.execute(self.sess, &StreamOperation { resolver }).await
            }
        }
    }

    /// A selected REJECT completes the attempt without entering the connector.
    pub(crate) async fn connect_datagram_using<C: DatagramConnector>(
        mut self, resolver: ThreadSafeDNSResolver, connector: &C,
    ) -> io::Result<Option<C::Datagram>> {
        if self.first_outbound().is_reject() {
            if let PreparedRoute::Group(execution, _) = &mut self.route {
                execution.complete_single(self.sess, false);
            }
            return Ok(None);
        }
        match &mut self.route {
            PreparedRoute::Protocol(handler) => {
                connector.connect(handler, self.sess, resolver).await
            }
            PreparedRoute::Group(execution, _) => {
                execution.execute_single(
                    self.sess, &DatagramOperation { connector, resolver },
                ).await
            }
        }.map(Some)
    }
}

struct GroupExecution<'a> {
    // One guard covers selection, all attempts and cancellation, including
    // dropping a prepared route before its first connection.
    trace: dial_trace::Attempt<'a>,
    frames: Frames<'a>,
    route: Option<Arc<dialer_route::Route>>,
    single_attempt: bool,
}

impl<'a> GroupExecution<'a> {
    fn new(root: &'a ProxyGroup, sess: &'a Session, single_attempt: bool) -> Self {
        // Retain the association once; derived TCP connections share its UDP route.
        let route = dialer_route::retain();
        let root_frame = Frame::new(Policy::Root(root), sess, single_attempt);
        let frames = Frames::new(root_frame);
        Self {
            trace: dial_trace::Attempt::new(&sess.proxy_chain),
            frames, route, single_attempt,
        }
    }

    fn leaf(&self) -> &ProtocolOutbound {
        self.frames.nested.last().or(self.frames.root.as_ref())
            .and_then(|frame| frame.selected.as_ref())
            .and_then(OutboundNode::as_protocol)
            .expect("prepared protocol leaf")
    }

    fn select_path(&mut self, sess: &Session) -> io::Result<()> {
        loop {
            let frame = self.frames.last_mut().expect("group frame");
            let group = frame.policy.group();
            let pinned = self.route.as_ref().and_then(|route| {
                route.selected(group.identity())
            });
            let cached = pinned.is_some();
            dial_trace::watch_members(group);
            let node = match pinned {
                Some(node) => node,
                None => {
                    static EMPTY: LazyLock<HashSet<usize>> = LazyLock::new(HashSet::new);
                    let excluded = frame.retry.as_ref().map_or(&*EMPTY, |r| &r.excluded);
                    group.select(sess, excluded)?.ok_or_else(|| io::Error::other(
                        format!("no proxy available for {}", group.name()),
                    ))?
                }
            };
            if !cached && let Some(route) = &self.route {
                route.remember(group.identity(), &node);
            }
            frame.started = (!self.single_attempt).then(Instant::now);
            let Some(nested_group) = node.as_group() else {
                frame.selected = Some(node);
                return Ok(());
            };
            frame.selected = Some(node.clone());
            let name = nested_group.name();
            if self.frames.len() >= 64
                || self.frames.iter().any(|frame| frame.policy.group().name() == name)
            {
                return Err(io::Error::other(format!(
                    "cyclic or too deep proxy group: {name}",
                )));
            }
            let nested = Frame::new(Policy::Nested(node), sess, self.single_attempt);
            self.frames.push(nested);
        }
    }

    async fn select_next(&mut self, sess: &Session) -> io::Result<()> {
        while let Err(err) = self.select_path(sess) {
            let Some(delay) = self.complete_attempt(sess, false) else {
                return Err(err);
            };
            drop(err);
            wait_retry(delay).await;
        }
        Ok(())
    }

    fn select_single(&mut self, sess: &Session) -> io::Result<()> {
        self.select_path(sess).inspect_err(|_| self.complete_single(sess, false))
    }

    /// Unwind completed groups. Leave the first group that can retry on top.
    fn complete_attempt(
        &mut self, sess: &Session, success: bool,
    ) -> Option<Duration> {
        while let Some(frame) = self.frames.last_mut() {
            let group = frame.policy.group();
            let selected = frame.selected.take();
            if let Some(selected) = &selected {
                if success {
                    dial_trace::watch_group(group, selected);
                }
                if let Some(started) = frame.started.take() {
                    group.record_result(
                        sess, selected.stats_key(), started.elapsed(), success,
                    );
                }
            }

            if success {
                sess.push_chain(group.name());
            } else {
                if let Some(route) = &self.route {
                    route.forget(group.identity());
                }
                if let (Some(retry), Some(selected)) = (&mut frame.retry, selected)
                    && retry.attempt < retry.limit
                {
                    retry.checkpoint.rollback(&sess.proxy_chain);
                    retry.excluded.insert(selected.identity());
                    let delay = group.retry_delay(retry.attempt);
                    retry.attempt += 1;
                    return Some(delay);
                }
            }
            self.frames.pop();
        }
        if success { self.trace.commit(); }
        None
    }

    async fn execute<O: ProtocolOperation>(
        &mut self, sess: &Session, operation: &O,
    ) -> io::Result<O::Output> {
        loop {
            let delay = {
                let result = operation.execute(self.leaf(), sess).await;
                match self.complete_attempt(sess, result.is_ok()) {
                    Some(delay) => delay,
                    None => return result,
                }
            };
            wait_retry(delay).await;
            self.select_next(sess).await?;
        }
    }

    async fn execute_single<O: ProtocolOperation>(
        &mut self, sess: &Session, operation: &O,
    ) -> io::Result<O::Output> {
        let result = operation.execute(self.leaf(), sess).await;
        self.complete_single(sess, result.is_ok());
        result
    }

    fn complete_single(&mut self, sess: &Session, success: bool) {
        debug_assert!(self.single_attempt);
        let retry = self.complete_attempt(sess, success);
        debug_assert!(retry.is_none());
    }
}

async fn wait_retry(delay: Duration) {
    if !delay.is_zero() {
        Box::pin(sleep(delay)).await;
    }
}

fn execute<'a, O: ProtocolOperation + 'a>(
    root: &'a ProxyGroup, sess: &'a Session, operation: O,
) -> impl Future<Output = io::Result<O::Output>> + Send + 'a {
    async move {
        // Keep the group state in one place when the caller dials immediately.
        let mut execution = GroupExecution::new(root, sess, false);
        execution.select_next(sess).await?;
        execution.execute(sess, &operation).await
    }
}

#[cfg(feature = "allocation-tests")]
impl OutboundNode {
    pub(crate) fn executor_layout(
        group: &ProxyGroup, sess: &Session, resolver: ThreadSafeDNSResolver,
    ) -> [(&'static str, usize); 8] {
        use std::mem::{size_of, size_of_val};
        let node = OutboundNode::Group(group.clone());
        let stream = StreamOperation { resolver: resolver.clone() };
        [
            ("executor policy", size_of::<Policy<'_>>()),
            ("executor frame", size_of::<Frame<'_>>()),
            ("executor frames", size_of::<Frames<'_>>()),
            ("executor connection result", size_of::<io::Result<AnyStream>>()),
            ("group preparation future", size_of_val(&node.prepare_stream(sess))),
            ("group executor TCP", size_of_val(&execute(group, sess, stream))),
            ("node TCP connect", size_of_val(&node.connect_stream(sess, resolver.clone()))),
            ("retry sleep", size_of_val(&sleep(Duration::ZERO))),
        ]
    }
}
