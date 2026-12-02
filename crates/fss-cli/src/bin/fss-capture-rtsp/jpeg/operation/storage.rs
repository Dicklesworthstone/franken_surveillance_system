#![forbid(unsafe_code)]
//! The existing root-last datagram store; no second packet format or opaque raw-TCP archive.

use super::*;
use std::collections::VecDeque;

use fss_packet::StreamKey;
use fss_publication::{LocalRootPublisher, PublishCancellation, PublishCutPoint};
use fss_reference::rtsp::RtspEvent;
use fss_reference::rtsp::datagram_archive::{DatagramArchive, DatagramPin};
use fss_reference::rtsp::framed::RtspWireFrame;
use fss_reference::rtsp::tcp::SsrcPolicy;

/// Original frames received before the native sender selection are bounded by
/// both the approved receiver memory limits and the approved source archive limits.
/// Their immutable receive times and order survive deferred scope construction.
pub(super) struct SourceArchive {
    archive: Option<DatagramArchive>,
    pending: VecDeque<RtspWireFrame>,
    pending_payload_bytes: u64,
    pending_memory_bytes: usize,
}
impl SourceArchive {
    pub(super) fn new(options: &Options, report: &mut Report) -> Result<Self, &'static str> {
        let archive = if options.scope.binding.ssrc_policy() == SsrcPolicy::Pinned {
            Some(
                DatagramArchive::new(options.scope.clone(), options.archive)
                    .map_err(|_| STORAGE)?,
            )
        } else {
            None
        };
        report.pin = archive.as_ref().map(DatagramArchive::pin);
        Ok(Self {
            archive,
            pending: VecDeque::new(),
            pending_payload_bytes: 0,
            pending_memory_bytes: 0,
        })
    }

    /// The transport continues using its immutable requested binding. Only this
    /// independently resolved source scope receives the actual native sender key.
    pub(super) fn bind(
        &mut self,
        key: Option<StreamKey>,
        options: &Options,
        report: &mut Report,
    ) -> Result<(), &'static str> {
        let Some(key) = key else {
            return Ok(());
        };
        if let Some(archive) = &self.archive {
            if archive.scope().binding.key() != key {
                return Err(SOURCE);
            }
        } else {
            let scope = options.resolved_scope(key).map_err(|_| SOURCE)?;
            self.archive = Some(DatagramArchive::new(scope, options.archive).map_err(|_| STORAGE)?);
        }
        report.bound_source = Some(key);
        report.pin = self.archive.as_ref().map(DatagramArchive::pin);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn retain(
        &mut self,
        frame: RtspWireFrame,
        key: Option<StreamKey>,
        options: &Options,
        publisher: &mut LocalRootPublisher,
        owner: &dyn Owner,
        work: &mut WorkBudget<'_>,
        report: &mut Report,
        out: &mut dyn Write,
    ) -> Result<Option<DatagramPin>, &'static str> {
        if let Err(error) = self
            .bind(key, options, report)
            .and_then(|()| report.emit_binding(owner, out))
            .and_then(|()| self.flush(publisher, owner, work, report, out))
        {
            unacknowledged(report, &frame);
            return Err(error);
        }
        if let Some(archive) = &mut self.archive {
            let before = archive.pin();
            let result = retain(&frame, archive, publisher, owner, work, report, out);
            // A failed output/checkpoint after publication must not relabel
            // this already acknowledged original as an unretained datagram.
            if result.is_err() && archive.pin() == before {
                unacknowledged(report, &frame);
            }
            return result.map(|()| Some(archive.pin()));
        }

        let admitted = (|| {
            let RtspEvent::Interleaved { channel, span } = frame.event() else {
                return Err(SOURCE);
            };
            if ![options.scope.channels.0, options.scope.channels.1].contains(channel) {
                return Err(SOURCE);
            }
            let payload_bytes = self
                .pending_payload_bytes
                .checked_add(span.len() as u64)
                .ok_or(WORK)?;
            // RtspWireFrame owns the exact wire plus its parsed payload view.
            let frame_memory = frame
                .expose_wire()
                .len()
                .checked_add(span.len())
                .ok_or(WORK)?;
            let memory_bytes = self
                .pending_memory_bytes
                .checked_add(frame_memory)
                .ok_or(WORK)?;
            if self.pending.len() >= options.reorder.max_packets
                || self.pending.len() >= options.archive.max_datagrams
                || memory_bytes > options.reorder.max_bytes
                || payload_bytes > options.archive.max_payload_bytes
            {
                return Err(STORAGE);
            }
            work.charge(1 + frame_memory as u64).map_err(|_| WORK)?;
            self.pending.try_reserve_exact(1).map_err(|_| STORAGE)?;
            Ok((payload_bytes, memory_bytes))
        })();
        match admitted {
            Ok((payload_bytes, memory_bytes)) => {
                self.pending.push_back(frame);
                self.pending_payload_bytes = payload_bytes;
                self.pending_memory_bytes = memory_bytes;
                Ok(None)
            }
            Err(error) => {
                unacknowledged(report, &frame);
                Err(error)
            }
        }
    }

    fn flush(
        &mut self,
        publisher: &mut LocalRootPublisher,
        owner: &dyn Owner,
        work: &mut WorkBudget<'_>,
        report: &mut Report,
        out: &mut dyn Write,
    ) -> Result<(), &'static str> {
        let Some(archive) = &mut self.archive else {
            return Ok(());
        };
        while let Some(frame) = self.pending.front() {
            let before = archive.pin();
            let result = retain(frame, archive, publisher, owner, work, report, out);
            if archive.pin() != before {
                let frame = self.pending.pop_front().ok_or(STATE)?;
                let RtspEvent::Interleaved { span, .. } = frame.event() else {
                    return Err(STATE);
                };
                self.pending_payload_bytes -= span.len() as u64;
                self.pending_memory_bytes -= frame.expose_wire().len() + span.len();
            }
            result?;
        }
        Ok(())
    }

    /// No sender or storage failure may hide owned originals behind a fake empty pin.
    pub(super) fn media_ready(&self) -> bool {
        self.archive.is_some() && self.pending.is_empty()
    }

    /// Explicitly account originals that never obtained durable acknowledgement.
    pub(super) fn retire(&mut self, report: &mut Report) {
        for frame in self.pending.drain(..) {
            unacknowledged(report, &frame);
        }
        self.pending_payload_bytes = 0;
        self.pending_memory_bytes = 0;
    }
}

pub(super) fn unacknowledged(report: &mut Report, frame: &RtspWireFrame) {
    report.unacknowledged_datagrams += 1;
    if let RtspEvent::Interleaved { span, .. } = frame.event() {
        report.unacknowledged_datagram_bytes += span.len() as u64;
    }
    report.unretained_wire_bytes += frame.expose_wire().len() as u64;
}

pub(super) struct Cancellation<'a> {
    pub(super) owner: &'a dyn Owner,
    pub(super) write: bool,
}
impl PublishCancellation for Cancellation<'_> {
    fn cancel_requested(&self, _: PublishCutPoint) -> bool {
        self.owner
            .checkpoint(if self.write {
                Effect::StorageWrite
            } else {
                Effect::StorageRead
            })
            .is_err()
    }
}

pub(super) fn open(
    options: &Options,
    owner: &dyn Owner,
) -> Result<LocalRootPublisher, &'static str> {
    owner.checkpoint(Effect::StorageWrite)?;
    // Ordinary recovery uses locks, holds, temporary cleanup and fsync. Both modes
    // authorize these metadata effects; replay never creates its source root.
    if options.replay.is_some() {
        let metadata =
            std::fs::symlink_metadata(&options.root).map_err(|_| "ERR-CAPTURE-RTSP-ROOT-001")?;
        owner.checkpoint(Effect::StorageWrite)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err("ERR-CAPTURE-RTSP-ROOT-001");
        }
    } else {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&options.root)
            .map_err(|_| "ERR-CAPTURE-RTSP-ROOT-001")?;
        owner.checkpoint(Effect::StorageWrite)?;
    }
    let publisher =
        LocalRootPublisher::open(&options.root, options.storage).map_err(|_| STORAGE)?;
    owner.checkpoint(Effect::StorageWrite)?;
    Ok(publisher)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn retain(
    frame: &RtspWireFrame,
    archive: &mut DatagramArchive,
    publisher: &mut LocalRootPublisher,
    owner: &dyn Owner,
    work: &mut WorkBudget<'_>,
    report: &mut Report,
    out: &mut dyn Write,
) -> Result<(), &'static str> {
    owner.checkpoint(Effect::StorageWrite)?;
    let plan = archive.prepare_frame(frame, work).map_err(|_| STORAGE)?;
    // Any failure after this point keeps both the last acknowledged pin and the
    // exact possibly-published candidate. Never retry it or silently skip an ordinal.
    report.pending = Some(plan.pin());
    let receipt = archive
        .publish(&plan, publisher, &Cancellation { owner, write: true }, work)
        .map_err(|_| STORAGE)?;
    report.pin = Some(receipt.record.pin);
    report.pending = None;
    owner.checkpoint(Effect::StorageWrite)?;
    report.emit(
        owner,
        out,
        "source_published",
        report::record(receipt.record),
    )
}
