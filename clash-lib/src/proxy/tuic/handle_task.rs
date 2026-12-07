use anyhow::{Result, anyhow};
use bytes::Bytes;
use std::{io, sync::Arc, time::Duration};

use crate::session::SocksAddr;

use super::{
    proto::{
        AddressRef, MAX_CONNECT_PREFIX_SIZE, ParsedPacket, encode_auth,
        encode_connect_prefix_to, encode_dissociate, encode_heartbeat,
        encode_single_packet, packet_fragments,
    },
    stream::TuicStream,
    types::{TuicConnection, TuicStreamLease},
};

impl TuicConnection {
    pub async fn tuic_auth(
        self: Arc<Self>,
        zero_rtt_accepted: Option<quinn::ZeroRttAccepted>,
    ) {
        if let Some(zero_rtt_accepted) = zero_rtt_accepted {
            tracing::debug!("[auth] waiting for connection to be fully established");
            zero_rtt_accepted.await;
        }

        tracing::debug!("[auth] generating authentication token via TLS exporter");
        let mut token = [0u8; 32];
        if let Err(err) = self.conn.export_keying_material(
            &mut token,
            self.uuid.as_bytes(),
            &self.password,
        ) {
            tracing::warn!("[auth] export_keying_material failed: {err:?}");
            return;
        }

        let auth_buf = encode_auth(self.uuid, token);
        match self.conn.open_uni().await {
            Ok(mut send) => {
                if let Err(err) = send.write_all(&auth_buf).await {
                    tracing::warn!("[auth] authentication sending error: {err}");
                    return;
                }
                if let Err(err) = send.finish() {
                    tracing::warn!("[auth] failed to finish authentication stream: {err}");
                    return;
                }
                match send.stopped().await {
                    Ok(None) => tracing::info!(
                        "[auth] authentication frame acknowledged for {uuid}",
                        uuid = self.uuid
                    ),
                    Ok(Some(code)) => tracing::warn!(
                        "[auth] authentication stream stopped by peer with code {code}"
                    ),
                    Err(err) => tracing::warn!(
                        "[auth] authentication stream acknowledgement failed: {err}"
                    ),
                }
            }
            Err(err) => {
                tracing::warn!("[auth] open_uni error: {err}");
            }
        }
    }

    pub async fn connect_tcp(
        lease: TuicStreamLease,
        addr: &SocksAddr,
    ) -> Result<TuicStream> {
        let addr_ref = AddressRef::from(addr);
        tracing::info!("[tcp] {addr_ref}");

        let (mut send, recv) = lease.conn().conn.open_bi().await.map_err(|e| {
            tracing::warn!("[tcp] failed open_bi stream to {addr_ref}: {e}");
            anyhow!(e)
        })?;

        let mut prefix = [0u8; MAX_CONNECT_PREFIX_SIZE];
        let prefix_len = encode_connect_prefix_to(addr_ref, &mut prefix);
        send.write_all(&prefix[..prefix_len]).await.map_err(|e| {
            tracing::warn!(
                "[tcp] failed writing connect prefix to {addr_ref}: {e}"
            );
            anyhow!(e)
        })?;

        Ok(TuicStream::new(send, recv, lease))
    }

    pub async fn send_stream_packet(
        &self,
        pkt: Bytes,
        addr: &SocksAddr,
        assoc_id: u16,
    ) -> Result<quinn::SendStream> {
        let pkt_id = self.get_next_pkt_id();
        let addr_ref = AddressRef::from(addr);
        tracing::debug!("[udp] [{assoc_id:#06x}] [to-quic] {addr_ref}");
        let wire_pkt = encode_single_packet(assoc_id, pkt_id, addr_ref, &pkt)?;
        // A payload slice can retain a larger allocation while we wait for a stream.
        drop(pkt);

        let mut send = self.conn.open_uni().await.map_err(|err| {
            tracing::warn!(
                "[udp] [{assoc_id:#06x}] [to-quic] to {addr_ref}: {err}"
            );
            anyhow!(err)
        })?;
        send.write_chunk(wire_pkt).await.map_err(|err| anyhow!(err))?;
        let _ = send.finish();
        Ok(send)
    }

    pub fn send_native_packet(
        &self, pkt: &[u8], addr: &SocksAddr, assoc_id: u16, max_size: usize,
    ) -> io::Result<()> {
        let pkt_id = self.get_next_pkt_id();
        let addr_ref = AddressRef::from(addr);
        // Constructor validation happens before any fragment is submitted.
        // Iterator or QUIC failures remain terminal: earlier fragments may exist.
        let frames = packet_fragments(assoc_id, pkt_id, addr_ref, pkt, max_size)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        for frame in frames {
            let frame = frame.map_err(io::Error::other)?;
            self.conn.send_datagram(frame).map_err(|err| {
                tracing::warn!(
                    "[udp] [{assoc_id:#06x}] [to-native] to {addr_ref}: {err}"
                );
                io::Error::other(err)
            })?;
        }
        Ok(())
    }

    /// Non-blocking datagram delivery used on `TuicConnection::init`'s single
    /// accept loop: never awaits a full session queue so one slow UDP consumer
    /// cannot stall other streams or datagrams on the same QUIC connection.
    pub fn dispatch_datagram_packet(&self, parsed: ParsedPacket) {
        let assoc_id = parsed.assoc_id;
        let pkt_id = parsed.pkt_id;

        tracing::debug!(
            "[udp] [{assoc_id:#06x}] [from-native] [{pkt_id:#06x}] from {addr}",
            addr = parsed.addr
        );

        // Sending can wake the receiver inline. Release the session table lock
        // before invoking its waker.
        let session = self.udp_sessions.read().get(&assoc_id).cloned();
        let Some(session) = session else {
            tracing::debug!(
                "[udp] [{assoc_id:#06x}] [from-native] [{pkt_id:#06x}] no active \
                 session"
            );
            return;
        };

        if let Err(err) = session.try_send(parsed) {
            tracing::debug!(
                "[udp] [{assoc_id:#06x}] [from-native] [{pkt_id:#06x}] dropping \
                 packet: {err}"
            );
        }
    }

    /// Async stream delivery used by per-uni-stream tasks so QUIC-mode packets
    /// apply backpressure without blocking `TuicConnection::init`.
    pub async fn dispatch_stream_packet(&self, parsed: ParsedPacket) {
        let assoc_id = parsed.assoc_id;
        let pkt_id = parsed.pkt_id;

        tracing::debug!(
            "[udp] [{assoc_id:#06x}] [from-quic] [{pkt_id:#06x}] from {addr}",
            addr = parsed.addr
        );

        let Some(session) = self.udp_sessions.read().get(&assoc_id).cloned() else {
            tracing::debug!(
                "[udp] [{assoc_id:#06x}] [from-quic] [{pkt_id:#06x}] no active \
                 session"
            );
            return;
        };

        if let Err(err) = session.send(parsed).await {
            tracing::warn!(
                "[udp] [{assoc_id:#06x}] [from-quic] [{pkt_id:#06x}] failed \
                 sending packet: {err}"
            );
        }
    }

    pub fn remove_udp_session(&self, assoc_id: u16) {
        self.udp_sessions.write().remove(&assoc_id);
    }

    pub async fn send_dissociate(&self, assoc_id: u16) -> Result<quinn::SendStream> {
        let buf = encode_dissociate(assoc_id);
        let mut send = self.conn.open_uni().await?;
        send.write_all(&buf).await?;
        let _ = send.finish();
        Ok(send)
    }

    async fn heartbeat(&self) -> Result<()> {
        self.check_open()?;
        let buf = encode_heartbeat();
        let _ = self.conn.send_datagram(buf);
        tracing::debug!("[tuic heartbeat] - {}", self.conn.remote_address());
        Ok(())
    }

    /// Periodic heartbeat task
    pub async fn cyclical_tasks(
        self: Arc<Self>,
        heartbeat_interval: Duration,
    ) -> anyhow::Error {
        let mut interval = tokio::time::interval(heartbeat_interval);
        // Consume immediate first tick to avoid racing authentication
        interval.tick().await;
        loop {
            tokio::select! {
                err = self.conn.closed() => return err.into(),
                _ = interval.tick() => {
                    if let Err(err) = self.heartbeat().await {
                        return err;
                    }
                }
            }
        }
    }
}
