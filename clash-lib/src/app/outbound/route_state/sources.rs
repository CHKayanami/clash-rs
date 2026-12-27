//! Ready-queue driven watcher set backed by `FuturesUnordered` so notification
//! work scales with woken sources rather than total watched sources.

use std::{
    collections::{HashMap, HashSet},
    future::{pending, poll_fn},
    pin::Pin,
    task::Poll,
};

use futures::{Stream, StreamExt, future::BoxFuture, stream::FuturesUnordered};
use tokio::{
    sync::{oneshot, watch::Receiver},
    task::{unconstrained, yield_now},
};

use crate::proxy::RouteChange;

/// Maximum outcomes polled in one unconstrained slice before yielding back to
/// the Tokio scheduler. Avoids splitting large notification bursts (e.g. batch
/// healthchecks) across multiple 50ms coalesce windows due to Tokio's 128-poll
/// cooperative budget while keeping per-poll work bounded.
const DRAIN_UNCONSTRAINED_CHUNK: usize = 1024;

enum WaitOutcome {
    Changed {
        id: usize,
        generation: u64,
        receiver: Receiver<()>,
        cancel: oneshot::Receiver<()>,
    },
    Cancelled,
}

async fn wait_source(
    id: usize,
    generation: u64,
    mut receiver: Receiver<()>,
    mut cancel: oneshot::Receiver<()>,
) -> WaitOutcome {
    tokio::select! {
        biased;
        _ = &mut cancel => WaitOutcome::Cancelled,
        res = receiver.changed() => match res {
            Ok(()) => WaitOutcome::Changed {
                id,
                generation,
                receiver,
                cancel,
            },
            Err(_) => WaitOutcome::Cancelled,
        },
    }
}

struct ActiveSource {
    generation: u64,
    _source: RouteChange,
    _cancel: oneshot::Sender<()>,
}

#[derive(Default)]
pub(crate) struct SourceWaitSet {
    active: HashMap<usize, ActiveSource>,
    futures: FuturesUnordered<BoxFuture<'static, WaitOutcome>>,
    next_gen: u64,
}

impl SourceWaitSet {
    pub(crate) fn insert_if_missing(&mut self, source: RouteChange) {
        let id = source.identity();
        if self.active.contains_key(&id) {
            return;
        }
        let generation = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        let receiver = source.subscribe();
        let (cancel_tx, cancel_rx) = oneshot::channel();
        self.active.insert(
            id,
            ActiveSource {
                generation,
                _source: source,
                _cancel: cancel_tx,
            },
        );
        self.futures
            .push(Box::pin(wait_source(id, generation, receiver, cancel_rx)));
    }

    pub(crate) fn ensure(&mut self, desired: Vec<RouteChange>) {
        for source in desired {
            self.insert_if_missing(source);
        }
    }

    pub(crate) fn sync(&mut self, desired: Vec<RouteChange>) {
        let mut wanted = HashSet::with_capacity(desired.len());
        for source in desired {
            wanted.insert(source.identity());
            self.insert_if_missing(source);
        }
        self.active.retain(|id, _| wanted.contains(id));
    }

    /// Waits until at least one active source changes and records the fired
    /// source identity into `fired_sources`. Cancel-safe across `tokio::select!`.
    pub(crate) async fn wait_any(&mut self, fired_sources: &mut HashSet<usize>) {
        if self.active.is_empty() {
            while let Some(WaitOutcome::Cancelled) = self.futures.next().await {}
            pending::<()>().await;
            return;
        }
        while let Some(outcome) = self.futures.next().await {
            match outcome {
                WaitOutcome::Cancelled => {}
                WaitOutcome::Changed {
                    id,
                    generation,
                    receiver,
                    cancel,
                } => {
                    if self
                        .active
                        .get(&id)
                        .is_some_and(|entry| entry.generation == generation)
                    {
                        fired_sources.insert(id);
                        self.futures.push(Box::pin(wait_source(
                            id, generation, receiver, cancel,
                        )));
                        return;
                    }
                }
            }
        }
        pending::<()>().await;
    }

    /// Drains already-ready notifications and records all fired source
    /// identities into `fired_sources`. Uses bounded `unconstrained` chunks so
    /// large bursts (>128 sources) finish in one batch without starving the
    /// scheduler.
    pub(crate) async fn drain_ready(&mut self, fired_sources: &mut HashSet<usize>) {
        let mut rearm = Vec::new();
        loop {
            let mut polled = 0usize;
            let hit_chunk_limit = unconstrained(poll_fn(|cx| {
                while polled < DRAIN_UNCONSTRAINED_CHUNK {
                    match Pin::new(&mut self.futures).poll_next(cx) {
                        Poll::Ready(Some(outcome)) => {
                            polled += 1;
                            if let WaitOutcome::Changed {
                                id,
                                generation,
                                receiver,
                                cancel,
                            } = outcome
                                && self
                                    .active
                                    .get(&id)
                                    .is_some_and(|entry| entry.generation == generation)
                            {
                                fired_sources.insert(id);
                                rearm.push((id, generation, receiver, cancel));
                            }
                        }
                        Poll::Ready(None) | Poll::Pending => {
                            return Poll::Ready(false);
                        }
                    }
                }
                Poll::Ready(true)
            }))
            .await;

            if !hit_chunk_limit {
                break;
            }
            yield_now().await;
        }
        for (id, generation, receiver, cancel) in rearm {
            self.futures
                .push(Box::pin(wait_source(id, generation, receiver, cancel)));
        }
    }
}
