use futures::{StreamExt, stream::FuturesUnordered};
use tokio::{
    runtime::Handle,
    sync::mpsc::Receiver,
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

use super::{PacketId, TuicStreamLease, UdpPacket};

pub(super) struct Association {
    pub id: u16,
    pub lease: TuicStreamLease,
}

impl Drop for Association {
    fn drop(&mut self) {
        let sender = self.lease.conn().udp_sessions.write().remove(&self.id);
        drop(sender);
    }
}

impl Association {
    fn detach(&self) {
        let sender = self.lease.conn().udp_sessions.write().detach(self.id);
        // Waking a receiver may re-enter the session table.
        drop(sender);
    }

    pub fn close_native(self, runtime: &Handle) {
        self.detach();
        if self.lease.conn().conn.close_reason().is_some() {
            return;
        }
        runtime.spawn(async move {
            let conn = self.lease.conn();
            let deadline = Instant::now() + conn.drain_timeout();
            let _ = timeout_at(deadline, async {
                if let Ok(send) = conn.send_dissociate(self.id).await
                    && matches!(send.stopped().await, Ok(None))
                {
                    self.lease.record_upload_ack_grace();
                }
            }).await;
        });
    }

    pub async fn run(self, mut input: Receiver<UdpPacket>, cancel: CancellationToken) {
        let conn = self.lease.conn();
        let mut pending = FuturesUnordered::new();
        // ACKs are observed while sending, even if the next open_uni stalls.
        // Publish only the latest timestamp when releasing the lease.
        let mut last_ack = None;
        let deadline;
        let timed_out = {
            let pump = async {
                let mut pkt_id = PacketId::default();
                loop {
                    let next = async {
                        let packet = input.recv().await?;
                        conn.send_stream_packet(
                            packet.data, &packet.dst_addr, self.id, pkt_id.take(),
                        ).await.ok()
                    };
                    tokio::pin!(next);
                    let send = loop {
                        tokio::select! {
                            biased;
                            Some(result) = pending.next(), if !pending.is_empty() => {
                                if matches!(result, Ok(None)) {
                                    last_ack = Some(Instant::now());
                                }
                            }
                            send = &mut next => break send,
                        }
                    };
                    let Some(send) = send else { break };
                    pending.push(send.stopped());
                }
            };
            tokio::pin!(pump);
            // Keep the same in-progress write on cancellation. Its stream
            // credit wait, queued packets and dissociation share one budget.
            let draining = tokio::select! {
                _ = cancel.cancelled() => true,
                _ = &mut pump => false,
            };
            self.detach();
            deadline = Instant::now() + conn.drain_timeout();
            draining && timeout_at(deadline, pump).await.is_err()
        };
        if !timed_out {
            let drain = async {
                while let Some(result) = pending.next().await {
                    if matches!(result, Ok(None)) {
                        last_ack = Some(Instant::now());
                    }
                }
            };
            let dissociate = async {
                if let Ok(send) = conn.send_dissociate(self.id).await {
                    let _ = send.stopped().await;
                }
            };
            let _ = timeout_at(deadline, async {
                tokio::join!(drain, dissociate);
            }).await;
        }
        if let Some(ack) = last_ack {
            self.lease.record_upload_ack_at(ack);
        }
    }
}
