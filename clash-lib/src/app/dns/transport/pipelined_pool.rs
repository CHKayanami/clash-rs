use std::sync::{Arc, atomic::AtomicUsize};

use tokio::io::{AsyncRead, AsyncWrite, WriteHalf, split};

use super::{
    dial::DialContext,
    lifecycle::LifecycleSlot,
    pipelined::PipelinedSession,
    retry::exchange_with_budget,
    session::{CloseReason, ReusableSession},
};
use crate::app::dns::query::QueryContext;

type Session<S> = PipelinedSession<WriteHalf<S>>;

impl<W: AsyncWrite + Unpin + Send + 'static> ReusableSession for PipelinedSession<W> {
    fn is_closed(&self) -> bool {
        PipelinedSession::is_closed(self)
    }

    async fn retire(&self, reason: CloseReason) {
        self.shutdown(reason.grace()).await;
    }
}

/// One reusable RFC 7766 session per TCP or TLS upstream.
pub(super) struct PipelinedPool<S> {
    session: LifecycleSlot<Session<S>>,
    active_tasks: Arc<AtomicUsize>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> PipelinedPool<S> {
    pub(super) fn new(active_tasks: Arc<AtomicUsize>) -> Self {
        Self {
            session: LifecycleSlot::new(),
            active_tasks,
        }
    }

    pub(super) async fn exchange<Fut>(
        &self,
        label: &'static str,
        dial: &DialContext,
        query: &QueryContext,
        connect: impl Fn() -> Fut,
    ) -> anyhow::Result<Vec<u8>>
    where
        Fut: Future<Output = anyhow::Result<S>>,
    {
        let build = || async {
            let (reader, writer) = split(connect().await?);
            Ok(PipelinedSession::new(reader, writer, self.active_tasks.clone()))
        };
        exchange_with_budget(label, dial.query_timeout, dial.dial_timeout, || async {
            let session = self.session.acquire_live(build).await?;
            let result = session.exchange(query, dial.query_timeout).await;
            self.session.finish_exchange(&session, result).await
        })
        .await
    }

    pub(super) async fn close(&self) {
        self.session.close_session().await;
    }
}
