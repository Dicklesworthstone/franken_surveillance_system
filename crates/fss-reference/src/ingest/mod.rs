//! Ingest adapters and stream framing utilities.
//!
//! Provides deterministic stream framing, marker validation, and source custody accounting
//! for incoming media streams before decode or cognition processing.

/// Opt-in activity/sentinel sampling with exact source-linked inclusion and skip receipts.
pub mod activity;
/// Complete, restart-reproducible detector/tracker reports over retained recordings.
pub mod analysis;
pub mod annexb;
/// Owner, approval-gated adoption of a site calibration per camera, retained as authority.
pub mod calibration_adoption;
/// Full camera-covariance screening of nominal coverage against image and privacy boundaries.
pub mod calibration_coverage;
pub mod calibration_invalidation;
/// Measured frozen-pose residuals and exact replay from retained native exposure evidence.
pub mod calibration_monitor;
/// Cross-camera association of tracked objects via time and geometry gates.
pub mod cross_camera;
/// Explicit model-output decoding and source-linked detector proposals.
pub mod detections;
/// Zone-gated event generation from confirmed tracks into the event plane.
pub mod eventgen;
pub mod file_adapter;
/// Bounded, resumable file-import part custody with explicit typed-reference verification.
pub mod file_publication;
/// Read-only reconstruction of exact file-part publication plans from retained manifests.
pub mod file_publication_recovery;
/// The acquisition lifecycle of one file import, driven through the core session (ADP-FILE-001).
pub mod file_session;
/// Deterministic scene-model foreground detection on decoded luma planes.
pub mod foreground;
/// Geometric (frustum and scene-mesh occlusion) visibility of owner ground-plane zones.
pub mod ground_visibility;
/// Bounded H.265/HEVC Annex-B access-unit splitting with exact source spans.
pub mod hevc_annexb;
/// Independently retained historical whole-recording visual-health diagnostics.
pub mod historical_health;
/// Motion-independent trained detector bursts across exact retained HTTP histories.
pub mod http_history_sentinel;
mod http_history_sources;
/// Restartable exact durable HTTP history → retained imports → native streaming watch reports.
pub mod http_history_watch;
/// Exact frozen-model execution on retained decoded frames and durable model outputs.
pub mod inference;
pub mod live_corroborate;
/// Whole-range MJPEG sampled dwell with bounded streaming perception and source-closed events.
pub mod long_dwell;
/// Source-backed native replay of committed whole-recording dwell events and screening.
pub mod long_dwell_replay;
/// Current source-bound cold inspection and native replay of whole-recording entry events.
pub mod long_event_replay;
/// Whole-recording motion-independent detector bursts with shared finite resources.
pub mod long_sentinel;
/// Whole-recording zone-entry observation over the native streaming perception pipeline.
pub mod long_watch;
pub mod mjpeg;
/// Offline source-preserving conversion of exact tensor weights into recorded models.
pub mod model_import;
pub mod model_pool;
/// Finite native MPEG-TS import with original transport custody and exact reconstructed AVC/HEVC.
pub mod mpeg_ts_import;
/// Source-preserving offline ONNX import into verified RGB detector packages.
pub mod onnx_package;
/// Explicit OSD / static-overlay ignore masks and read-only corner-clock candidate proposals.
pub mod osd_mask;
/// Bounded, source-gap-aware pixel-change measurements over recorded frames.
pub mod pixel_change;
/// Owner-declared, approval-gated per-sensor privacy masks applied at retained decode.
pub mod privacy_mask;
/// Explicit native activity over two exact retained JPEG segments, with complete replay custody.
pub mod recorded_activity;
/// Two-sensor ground-zone entries associated under explicit gates into corroborated events.
pub mod recorded_corroboration;
/// Retained per-(sensor, zone, interval) coverage witnesses of the recorded pipelines.
pub mod recorded_coverage;
/// Canonical JPEG decoding and durable source-linked luma publications.
pub mod recorded_decode;
/// Source-closed, separately approved sampled-dwell hypotheses from retained watch observations.
pub mod recorded_dwell;
/// Durable unresolved event candidates from exact replayed analysis reports.
pub mod recorded_event;
/// Conservative source-linked visual screening with receipt-bound coverage withdrawal.
pub mod recorded_health;
/// Model-free decode→foreground→Kalman→zone candidates with exact-approval publication.
pub mod recorded_watch;
/// Bounded recording-to-model-to-analysis execution with verified restart reuse.
pub mod recording_pipeline;
/// Restart-safe recovery and verified reads of completed file imports.
pub mod retained;
/// Fast Stage 2 active-ROI motion cropping directly on zero-copy `Arc<MaskedFrameView>` (`RC-20`, `RC-21`).
pub mod roi_crop;
/// Recorded RTP continuity driven through the core acquisition session (fss-2h5zq.29).
pub mod rtp_continuity;
/// Bounded recorded-RTP framing and source-preserving ingest.
pub mod rtpdump;
/// Motion-independent trained detector bursts across exact retained RTSP campaign attempts.
pub mod rtsp_campaign_sentinel;
mod rtsp_campaign_sources;
/// Exact retained RTSP campaigns through independent source-verified watch epochs.
pub mod rtsp_campaign_watch;
/// Source-preserving offline import of exact native AVC/HEVC recording windows.
pub mod rtsp_import;
/// Source-closed finite RTP/JPEG prefix imports for existing retained image consumers.
pub mod rtsp_jpeg_import;
/// Selected independent RTSP recordings through retained imports and whole-recording watch.
pub mod rtsp_selected_watch;
/// Recorded RTSP/1.0 interleaved-TCP transcript ingest through capsules, continuity, and ledger.
pub mod rtsp_transcript;
/// Exact current adopted calibration geometry for retained scene reconstruction.
pub mod scene_calibration;
/// Owner site calibration: atlas localization, joint refinement, digest-bound record.
pub mod site_calibration;
/// Retained continuity witnesses of live or virtual sources and the stored-witness absence rule.
pub mod source_coverage;
/// Constant-space sampled occupancy across caller batches, with atomic bounded admission.
pub mod streaming_dwell;
/// Opt-in decode refusals as typed coverage gaps with IDR/IRAP resumption.
pub mod tolerant_decode;
/// Constant-velocity Kalman filter tracker with IoU-based data association.
pub mod tracker;
/// Bounded, history-linked, single-camera association of detector proposals.
pub mod tracking;
/// Owner-authorized TUTK/IOTC NEW-protocol (0xCC51) live adapter: acquisition
/// lifecycle, frame custody capsules, and ledger batches over fss-tutk.
pub mod tutk;
/// AOSU/Tuya homebase → evidence semantics: vendor-derived event candidates,
/// wake-provenanced segments, device-state reports, and battery/event-driven
/// coverage honesty (LAB-AOSU-6).
pub mod tuya;
/// Exact retained native luma and current privacy through atlas matching into pose proposals.
pub mod twin_localization;
/// Conservative sampled-occupancy episodes from consecutive actual track observations.
pub mod zone_dwell;

pub use annexb::{
    AnnexBAccessUnit, AnnexBError, AnnexBLimits, AnnexBNal, AnnexBScan, CEILING_MAX_NAL_BYTES,
    DEFAULT_MAX_AUS, DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_NAL_BYTES, DEFAULT_MAX_NALS, SourceSpan,
    split_annexb,
};
pub use file_adapter::{
    ADP_FILE_GENERATION, ADP_FILE_ROW_ID, AVI_STRUCTURE_REASON_PREFIX,
    CONTAINER_TRUNCATED_TAIL_REASON, CaptureHint, DEFAULT_CHUNK_BYTES, DetectedFileFormat,
    FILE_IMPORT_MANIFEST_SCHEMA, FLV_PARAMETER_SET_REASON_PREFIX, FLV_STRUCTURE_REASON_PREFIX,
    FileFormatHint, FileImport, FileImportManifest, FileIngestAdapter, FileIngestError,
    FileIngestFailure, FileIngestLimits, FileIngestOutcome, FileIngestReceipt, FileIngestRequest,
    FileOmissionSpan, MAX_BATCH_DELTAS, MKV_HEVC_PARAMETER_SET_REASON_PREFIX,
    MKV_PARAMETER_SET_REASON_PREFIX, MKV_STRUCTURE_REASON_PREFIX,
    MP4_AVC_INBAND_ENTRY_REASON_PREFIX, MP4_HEVC_INBAND_ENTRY_REASON_PREFIX,
    MP4_HEVC_PARAMETER_SET_REASON_PREFIX, MP4_PARAMETER_SET_REASON_PREFIX,
    MP4_STRUCTURE_REASON_PREFIX, SegmentSpan, compute_import_identity, default_adapter_identity,
    fetch_segment_bytes, sniff_format, sniff_format_with_hint,
};
pub use file_session::{AcquisitionRetention, FileAcquisitionHistory, FileSessionEnding};
pub use hevc_annexb::{HEVC_AU_GROUPING, HevcAccessUnit, HevcNal, HevcScan, split_hevc_annexb};
pub use mjpeg::{
    JpegFinding, JpegFrameSpan, JpegProcess, JpegScan, JpegSofInfo, JpegSplitError, MjpegLimits,
    OmissionReason, OmissionSpan, split_jpeg_stream,
};
pub use retained::{
    RetainedFileImport, RetainedMatroskaSelection, RetainedMovieSelection, RetainedReadLimits,
    VerifiedChunkCache,
};

/// Native JPEG RGB through privacy projection, resize and frozen neural graph execution.
pub mod rgb_inference;

/// Actual RGB dense heads to complete source-space, privacy-screened detector proposals.
pub mod rgb_detections;

/// Source-bound RGB class trajectories and observed image-zone events.
pub mod rgb_tracking;

/// Native, explicit-authority HTTP MJPEG with raw-read custody backpressure.
pub mod http_camera;

/// Durable original HTTP reads and exact, source-verified cold prefix recovery.
pub mod http_archive;

/// Exact archived HTTP/MJPEG originals into source-closed retained recording imports.
pub mod http_import;
/// Native trained detection over an exact, explicitly selected HTTP response prefix.
pub mod http_prefix_sentinel;

/// Source-closed RGB perception evidence with actual native replay after restart.
pub mod rgb_evidence;

/// Opt-in decodable synthetic MJPEG sources with bounded fragmentation and custody.
pub mod virtual_mjpeg;

/// Durable original RGB evidence and exact native replay after a cold restart.
pub mod rgb_archive;

/// Exact retained HTTP prefixes through the native HTTP/MJPEG parsers, without invented EOF.
pub mod http_replay;

/// Explicit native recording with durable-before-parse custody and cold-replay completion.
pub mod http_recording;

/// Exclusive durable HTTP recording through native RGB inference, anonymous tracks and zones.
pub mod http_rgb_recording;

/// Digest-pinned offline RGB detector packages loaded only through verification.
pub mod rgb_package;

/// Retained recordings through a verified RGB detector package into source-space proposals.
pub mod package_detect;

// Native implementation is private: callers enter through the context-bound owner.
/// Detection cascade: cheap-gate-selected frames through a verified detector package.
pub mod detector_cascade;
mod detector_cascade_engine;

/// Native retained tracks evaluated against an explicit labelled clip with source-derived pins.
pub mod package_evaluation;
/// Retained package detections tracked into unresolved recorded events (report/prepare/publish).
pub mod package_event;
/// Source-authenticated package tracks projected into conditional anonymous handoff queries.
pub mod package_handoffs;
/// Retained class-selected package tracks, observed image-zone transitions and sampled dwell.
pub mod package_zones;
/// Read-only QSR observations over cold-verified, historically screened package-zone reports.
pub mod qsr_observations;

/// Opt-in, source-bound visual-degradation screening before recorded watch publication.
pub mod sensor_health;

/// Live native results released only after source-closed detector evidence is ledgered.
pub mod http_rgb_evidence;

/// Cold native detector/temporal replay checked against exact HTTP evidence pins.
pub mod http_rgb_evidence_replay;

/// Durable ordered HTTP/RGB history with complete temporal replay configuration.
pub mod http_rgb_history;

/// Whole-session native replay from an exact committed HTTP RGB history tip.
pub mod http_rgb_history_replay;

/// Bounded native HTTP reacquisition with exact source-generation handoffs.
pub mod http_reconnect;

/// Durable-before-parse native HTTP reacquisition with exact per-generation custody pins.
pub mod http_reconnect_recording;

/// Explicit source-verified publication and cold reads of native H.264/H.265 frames.
pub mod video_publication;
