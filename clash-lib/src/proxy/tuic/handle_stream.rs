use super::{proto::decode_relay_datagram, types::TuicConnection};
use crate::proxy::{tuic::types::UdpRelayMode, utils::quic_datagram::RouteCache};
use bytes::Bytes;
use std::sync::Arc;
use tracing::trace;

impl TuicConnection {
    pub async fn accept_uni_stream(&self) -> anyhow::Result<quinn::RecvStream> {
        let recv = self.conn.accept_uni().await?;
        Ok(recv)
    }

    pub async fn reject_bi_stream(&self) -> anyhow::Result<()> {
        drop(self.conn.accept_bi().await?);
        tracing::warn!("[relay] unexpected bidirectional stream");
        Ok(())
    }

    pub async fn handle_uni_stream(self: Arc<Self>, mut recv: quinn::RecvStream) {
        trace!("[relay] incoming unidirectional stream");

        match recv.read_to_end(super::proto::MAX_PACKET_FRAME_SIZE).await {
            Ok(data) => {
                let bytes = Bytes::from(data);
                match super::proto::decode_packet_frame(bytes) {
                    Ok(parsed) => {
                        self.dispatch_stream_packet(parsed).await;
                    }
                    Err(err) => {
                        tracing::warn!(
                            "[relay] incoming uni stream decode error: {err}"
                        );
                    }
                }
            }
            Err(err) => {
                tracing::warn!(
                    "[relay] incoming unidirectional stream read error: {err}"
                );
            }
        }
    }

    pub(crate) fn datagram_handler(&self) -> impl FnMut(Bytes) + '_ {
        let mut cache = RouteCache::default();
        move |dg| {
            trace!("[relay] incoming datagram");

            match decode_relay_datagram(dg) {
                Ok(None) => {
                    tracing::debug!("[relay] incoming heartbeat");
                }
                Ok(Some(parsed)) => {
                    if self.udp_relay_mode != UdpRelayMode::Native {
                        tracing::warn!(
                            "[relay] received packet datagram in non-native relay mode"
                        );
                        return;
                    }
                    self.dispatch_datagram_packet(parsed, &mut cache);
                }
                Err(err) => {
                    tracing::warn!("[relay] incoming datagram decode error: {err}");
                }
            }
        }
    }
}
