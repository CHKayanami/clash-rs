//! Synchronous sends borrow immutable ingress owners. Only an unsent suffix is
//! copied into the ordinary queue, before the device may recycle those owners.
use std::{mem::MaybeUninit, slice::from_raw_parts, sync::Arc};
use super::*;
use crate::{app::dispatcher::udp::association::{direct::Upload, flow::FlowState},
    proxy::{direct::native::SendWorkspace, datagram::batch::MAX_BATCH_BYTES, utils::udp_batch::DatagramSlice}, session::SocksAddr};

pub(in crate::app::dispatcher::udp::association::direct::engine) struct BorrowedWorkspace {
    pub send: Box<SendWorkspace>,
    owners: Vec<Arc<FlowState>>,
    owner_index: Vec<usize>,
    upload_index: Vec<usize>,
}

impl BorrowedWorkspace {
    pub fn new() -> Self {
        Self {
            send: Box::default(),
            owners: Vec::with_capacity(MAX_DIRECT_BATCH_PACKETS),
            owner_index: Vec::with_capacity(MAX_DIRECT_BATCH_PACKETS),
            upload_index: Vec::with_capacity(MAX_DIRECT_BATCH_PACKETS),
        }
    }
}

struct Batch<'a, 'w> {
    slices: [MaybeUninit<DatagramSlice<'a>>; MAX_DIRECT_BATCH_PACKETS],
    workspace: &'w mut BorrowedWorkspace,
    count: usize,
    bytes: usize,
}

impl Drop for Batch<'_, '_> {
    fn drop(&mut self) {
        self.workspace.owners.clear();
        self.workspace.owner_index.clear();
        self.workspace.upload_index.clear();
    }
}

impl<'a, 'w> Batch<'a, 'w> {
    fn new(workspace: &'w mut BorrowedWorkspace) -> Self {
        workspace.owners.clear();
        workspace.owner_index.clear();
        workspace.upload_index.clear();
        Self {
            slices: [const { MaybeUninit::uninit() }; MAX_DIRECT_BATCH_PACKETS],
            workspace,
            count: 0,
            bytes: 0,
        }
    }

    fn slices(&self) -> &[DatagramSlice<'a>] {
        // SAFETY: `DatagramSlice` is `Copy` with no `Drop`, and slots `0..self.count`
        // were initialized via `MaybeUninit::write` before `self.count` was incremented.
        unsafe { from_raw_parts(self.slices.as_ptr().cast(), self.count) }
    }

    fn split_send(&mut self) -> (&[DatagramSlice<'a>], &mut SendWorkspace) {
        // SAFETY: `DatagramSlice` is `Copy` with no `Drop`, and slots `0..self.count`
        // were initialized via `MaybeUninit::write` before `self.count` was incremented.
        let slices = unsafe { from_raw_parts(self.slices.as_ptr().cast(), self.count) };
        (slices, &mut self.workspace.send)
    }

    fn collect(&mut self, state: &mut AssociationState, uploads: &[&'a Upload], cursor: &mut usize, now: Instant) {
        while let Some(upload) = uploads.get(*cursor) {
            if upload.segmentation.is_some() || self.count == MAX_DIRECT_BATCH_PACKETS { break; }
            let length = upload.data().len();
            if self.count > 0 && self.bytes + length > MAX_BATCH_BYTES { break; }
            let owner = self.workspace.owners.iter().position(|flow| flow.id == upload.id);
            let index = if let Some(index) = owner {
                // Cached owners can be closed concurrently by another worker.
                if self.workspace.owners[index].is_closed() { *cursor += 1; continue; }
                index
            } else {
                let Some(flow) = state.direct_flow(upload.id, now) else { *cursor += 1; continue; };
                let index = self.workspace.owners.len();
                self.workspace.owners.push(flow);
                index
            };
            let flow = &self.workspace.owners[index];
            let SocksAddr::Ip(destination) = flow.target else { break; };
            self.slices[self.count].write(DatagramSlice {
                header: &[],
                payload: upload.data(),
                destination,
            });
            self.workspace.owner_index.push(index);
            self.workspace.upload_index.push(*cursor);
            self.count += 1;
            self.bytes += length;
            *cursor += 1;
        }
    }

    fn complete(&self, state: &mut AssociationState, count: usize, now: Instant) {
        let slices = self.slices();
        let mut index = 0;
        while index < count {
            let owner = self.workspace.owner_index[index];
            let mut bytes = 0;
            while index < count && self.workspace.owner_index[index] == owner {
                bytes += slices[index].payload.len();
                index += 1;
            }
            state.sent_direct(&self.workspace.owners[owner], bytes, now);
        }
    }

    fn retain(&self, session: &mut Session, uploads: &[&'a Upload], from: usize, now: Instant) {
        for index in from..self.count {
            let flow = &self.workspace.owners[self.workspace.owner_index[index]];
            let upload = uploads[self.workspace.upload_index[index]];
            session.retain_admitted(upload, flow, 0, None, now);
        }
    }
}

impl Session {
    pub(in crate::app::dispatcher::udp::association::direct::engine) fn upload_borrowed(&mut self, cx: &mut Context<'_>, uploads: &[&Upload], checked: bool, now: Instant, workspace: &mut BorrowedWorkspace) -> Work {
        if !checked && !self.poll_control(cx) { return Work { close: true, ..Work::default() }; }
        let mut work = if self.has_upload() { self.poll_send(cx, now) } else { Work::default() };
        let mut cursor = 0;
        while cursor < uploads.len() && !work.close {
            if self.has_upload() || self.datagram.native_udp().is_none() {
                self.upload_owned(cx, uploads[cursor], now, &mut work); cursor += 1; continue;
            }
            if uploads[cursor].segmentation.is_some() {
                self.upload_segmented(cx, uploads[cursor], now, &mut work, &mut workspace.send); cursor += 1; continue;
            }
            let mut batch = Batch::new(workspace);
            batch.collect(&mut self.state, uploads, &mut cursor, now);
            if batch.count == 0 {
                if cursor < uploads.len() {
                    // Unsupported physical addresses retain ordinary validation
                    // and per-datagram error handling without reordering a prefix.
                    self.upload_owned(cx, uploads[cursor], now, &mut work); cursor += 1;
                }
                continue;
            }
            let (slices, send) = batch.split_send();
            let result = self.datagram.native_udp().unwrap().poll_send_slices_with(cx, slices, send);
            match result {
                Poll::Pending => batch.retain(self, uploads, 0, now),
                Poll::Ready(result) => {
                    assert!(result.sent > 0 || result.error.is_some(), "borrowed UDP send made no progress");
                    batch.complete(&mut self.state, result.sent, now);
                    work.frames += result.sent;
                    work.bytes += batch.slices()[..result.sent].iter().map(|slice| slice.payload.len()).sum::<usize>();
                    work.progress = true;
                    let mut retained = result.sent;
                    if let Some(error) = result.error {
                        retained += 1; work.frames += 1;
                        work.close = !self.state.send_error(error) || result.fatal;
                    }
                    if !work.close {
                        batch.retain(self, uploads, retained, now);
                        work.again |= retained < batch.count;
                    }
                },
            }
        }
        work
    }

    fn retain_admitted(&mut self, upload: &Upload, flow: &Arc<FlowState>, offset: usize,
        segmentation: Option<u16>, now: Instant) {
        // These bytes precede anything enqueued into cold after admission.
        // Retention is transport completion, not a second policy decision.
        let mut packet = upload.retain_from(offset).packet;
        packet.dst_addr = flow.target.clone();
        assert!(self.aggregate.is_none() && self.deferred.is_none(), "borrowed UDP suffix has an earlier owner");
        if let Some(size) = segmentation.and_then(NonZeroU16::new) {
            assert!(self.sending.is_empty(), "borrowed UDP segments overtake queued data");
            self.aggregate = Some((DatagramSegments { packet, size: Some(size) }, 0));
        } else {
            // collect() uses the same byte/packet bounds as this owned queue.
            self.sending.push(packet).expect("borrowed UDP suffix exceeds its queue");
        }
        self.state.retain_direct(flow, now);
    }

    fn upload_owned(&mut self, cx: &mut Context<'_>, upload: &Upload, now: Instant, work: &mut Work) {
        if upload.segmentation.is_some() || self.has_aggregate() { work.merge(self.poll_send(cx, now)); }
        if work.close { return; }
        if !self.can_upload(upload.segmentation) {
            tracing::trace!("DIRECT UDP send batch full, dropping packet"); return;
        }
        if self.upload(upload.retain(), upload.segmentation, now) {
            if upload.segmentation.is_some() || self.upload_full() { work.merge(self.poll_send(cx, now)); }
        } else { tracing::trace!("DIRECT UDP send batch full, dropping packet"); }
    }

    fn upload_segmented(&mut self, cx: &mut Context<'_>, upload: &Upload, now: Instant, work: &mut Work, workspace: &mut SendWorkspace) {
        let Some(flow) = self.state.direct_flow(upload.id, now) else { return; };
        let SocksAddr::Ip(destination) = flow.target else {
            self.upload_owned(cx, upload, now, work); return;
        };
        let size = usize::from(upload.segmentation.unwrap());
        let result = self.datagram.native_udp().unwrap().poll_send_segments_with(cx, upload.data(), destination, size, workspace);
        let mut offset = 0;
        match result {
            Poll::Pending => {},
            Poll::Ready(result) => {
                assert!(result.bytes > 0 || result.error.is_some(), "borrowed UDP segments made no progress");
                offset += result.bytes; work.bytes += result.bytes; work.frames += 1; work.progress = true;
                if result.bytes > 0 { self.state.sent_direct(&flow, result.bytes, now); }
                if let Some(error) = result.error {
                    offset += result.failed;
                    work.close = !self.state.send_error(error) || result.fatal;
                }
                work.again |= !work.close && offset < upload.data().len();
            },
        }
        if !work.close && offset < upload.data().len() {
            self.retain_admitted(upload, &flow, offset, upload.segmentation, now);
        }
    }
}

#[cfg(test)]
mod tests;
