#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
#![feature(portable_simd)]
//! Deterministic virtual acquisition and replay reference for FSS.
//!
//! Source truth is generated before transport truth. Delivery loss, duplication, reordering, and
//! corruption are explicit derived observations and can never rewrite retained source bytes. The
//! end-to-end helper publishes source/delivery object graphs root-last and then commits one
//! canonical authority delta through `fss-publication`.

pub mod activity;
/// Independent original-frame replay of retained native activity computations; cognition only.
pub mod activity_replay;
mod adapter_aosu;
/// Exact-tuple compatibility claims, expiry, drift detection, quarantine, safe standards
/// alternatives (`DOC-028` / `fss-x4a.5.28`), and live exact-tuple compatibility registry
/// (`SCHEMA-ADAPTER-CERT-001`, `INV-024`).
pub mod adapter_compatibility;
mod adapter_dji_flip;
mod adapter_insta_link;
mod adapter_onvif_m;
mod adapter_onvif_t;
mod adapter_replay;
mod adapter_rtsp_row;
mod adapter_s3_import;
pub mod adapter_uvc;
pub mod adapter_uvc_mode;
pub mod adapter_uvc_session;
/// Pure-Rust `#![forbid(unsafe_code)]` Linux V4L2/UVC capture driver, hot-unplug gap recovery, and `/proc/self/fd` `INV-008` zero-audio audit (`RC-08`).
pub mod adapter_uvc_v4l2;
/// Safe Linux V4L2/UVC kernel boundary, Hindsight replay, anti-spin guard, and `BufferAccountant` ceiling (`DEP-V4L2-001`, `RC-93`).
pub mod adapter_uvc_v4l2_kernel;
mod adapter_wyze;
/// Exact adjacent event-revision changes under current immutable metadata authority.
pub mod agent_event_changes;
/// Exact H0/H1 event metadata descriptors for durable session-bound evidence hydration.
pub mod agent_event_hydration;
/// Read-only `session.follow` (AOP-004): meaningful deltas since an earlier committed anchor.
pub mod agent_follow;
pub mod agent_footage;
pub mod agent_localizations;
/// Canonical read-only ONVIF vendor-claim interpretation over exact retained sources.
pub mod agent_onvif;
/// Read-only deployment orientation (AOP-003) and event explanation (AOP-011).
pub mod agent_orient;
/// Canonical read-only QSR observations from retained screened detector evidence.
pub mod agent_qsr;
/// Bounded AOP-005 queries of committed event records, with exact continuations.
pub mod agent_query;
/// Conjunctive multi-camera query routing via pure-Rust Leapfrog Triejoin (`ALG-LEAPFROG-001`, `RC-100`).
pub mod agent_query_leapfrog;
/// Protected deployment context for exact native recording metadata queries.
pub mod agent_recording_context;
/// Read-only, exactly pinned native AVC/HEVC catalog metadata discovery.
pub mod agent_recordings;
/// Bounded metadata discovery of retained detector and screened-zone report handles.
pub mod agent_report_catalog;
pub mod agent_session;
pub mod agent_sources;
/// Source-verified observations from an exact retained detector report and tracking recipe.
pub mod agent_tracks;
mod alert;
/// Exact owner-approved cancellation of prepared alerts, never a resend or delivery claim.
pub mod alert_control;
/// Owner-attested reconciliation of a dispatched alert (operator_asserted, never a provider receipt).
pub mod alert_reconcile;
/// Opt-in pure-Rust G.711 (mu-law/A-law) & AAC-LC audio anomaly energy/spectral gate (`RC-23`, `INV-008`).
pub mod audio_anomaly_gate;
/// Indivisible durable 9-dimension double-entry budget journal & affine `BudgetReservation` (`RC-90`).
pub mod budget_journal;
/// North Star Scenario `NS-4` (`fss-x4a.5.58.4`): exact-tuple firmware drift proof matrix, root-last bundle publisher, and standalone verifier.
pub mod ns_4_exact_tuple_drift;
/// North Star Scenario `NS-5` (`fss-x4a.5.58.5`): manual drone-assisted calibration optimizer, 20-step proof matrix, root-last bundle publisher, and standalone verifier.
pub mod ns_5_manual_drone_calibration;
/// Integrated one-version `media -> model -> graph -> event -> ATP` replay scenario (`FSS-199`).
pub mod one_version_replay;
/// Shared bounded immutable custody reads for retained source consumers.
pub mod retained_source;
/// Native HTTP alert relay with durable-before-send commitment and explicit outcomes.
pub use alert::webhook;
/// The reader trait itself, re-exported so in-crate consumers can name it as `crate::RetainedSource`.
pub use retained_source::RetainedSource;

mod bundle;
/// Full-camera screened, per-zone coverage proposals; no effect authority.
pub mod calibrated_coverage;
mod calibration;
/// Calibration invalidators, cross-camera cascade, and two-phase atomic rollback (`FSS-091`).
pub mod calibration_lifecycle;
mod capture;
/// Certified-absence objects carrying all 8 FSS-244 witnesses and `FSSABS01` durable codec.
pub mod certified_absence;
mod clock;
mod clock_sync;
mod context_binding;
/// Certified single points of failure of retained coverage (`ALG-BRIDGE-001`); read-only.
pub mod coverage_graph;
/// Exact certain-witness timelines over one committed deployment; read-only.
pub mod coverage_timeline;
/// Second independent local `.fmpk` crop verifier (`MOD-FSS-CROP-VERIFIER-001`, `RC-20`, `INV-055`).
pub mod crop_verifier_package;
pub mod decode;
/// Graph-complete deletion closure of retained imports (FSS-037; effect plane).
pub mod deletion;
mod delivery;
/// Bounded, exact local recovery bundles with fenced restoration and root-last activation.
pub mod deployment_backup;
/// Durable agent sessions and root-last handoffs over a deployment root (AOP-001, AOP-002,
/// AOP-012); agent-plane writes only.
pub mod deployment_session;
/// Read-only, authority-pinned operational inventory of retained deployment state.
pub mod deployment_status;
pub mod discovery;
pub mod doctor;
/// Wasserstein-W1 DRO + CVaR tail-risk WorldEnvelope guards and Pearl SCM do-calculus (`RC-102`).
pub mod dro_scm_guard;
mod durable_effect;
/// Bounded pure-Rust encode and rendition kernels (FSS-055).
pub mod encode_rendition;
mod encoded_fixture;
mod error;
pub mod evaluation;
/// Exact-approval operator lifecycle reviews of retained events.
pub mod event_review;
/// Certified EvidenceClaimGraph projection over verified deployment event heads.
pub mod evidence_claim_graph;
/// Approval-gated, redacted P5 event evidence export roots.
pub mod evidence_export;
/// Executor-backed activity observations over decoded pixels (fss-2h5zq.51); cognition only.
pub mod executor_activity;
/// First-party activity model as an immutable, verified FMPK package (fss-2h5zq.49).
pub mod executor_activity_package;
/// Bounded portable redacted exports, verified offline against an independently supplied root.
pub mod export_package;
mod extrinsics;
/// Durable native reconnect boundaries and bounded cold history verification.
pub mod http_reconnect_history;
mod hydration;
/// Scalar image resize/color/normalize reference kernels (FSS-122).
pub mod image_kernels;
pub mod ingest;
/// Static kernel dispatch planner and decision-path receipts (FSS-141).
pub mod kernel_dispatch;
/// Bounded, generation-pinned, pressure-aware live preview fan-out (FSS-057).
pub mod live_preview_fanout;
/// Live `fss-search` DBSP operational-memory and trauma-guard bridge (`RC-92`).
pub mod live_search_memory;
mod meaningful_delta;
pub mod media_fixture;
/// Non-destructive v1-to-v2 deployment upgrader, format detection, and equivalence receipts.
pub mod migration;
mod model;
pub mod model_receipt;
/// CPU thermal/pressure-aware model scheduler with hard floors and FSSMMS01 receipts (FSS-150).
pub mod model_scheduler;
/// Pure-Rust RFC 6455 WebSocket transport (`SSO-05`) and audio hard-off guard over `Tls13Stream`.
pub mod net;
/// Deterministic staged natural-language to `AgentQueryPlan` compiler (`DOC-033` / `INV-088`).
pub mod nl_query_compiler;
/// Production TLS 1.3 HMAC-signed webhooks, multi-channel relays (ntfy, Pushover, SMTP), and escalation policies.
pub mod notify;
/// Pixel-free advisory semantic observer cognition (`SSO-11` `Span-02` anytime `WorldEnvelope` adjudicator).
pub mod observer_cognition;
/// Shared semantic observer traits, fail-closed SSRF DNS policy, ON-LAN pre-egress privacy firewall (`SSO-04`), and bounded HTTP/1.1 drivers (`SSO-06`).
pub mod observer_net;
/// Owner-scoped, read-only ONVIF Media1 negotiation into the native RTSP path.
pub mod onvif;
pub mod optimized_executor;
/// Exactly approved, event-linked original footage; separate from redacted metadata exports.
pub mod original_media_export;
mod outcome;
mod packet_fault;
/// Certified structural projection of immutable control plans into PlanObligationGraph.
pub mod plan_obligation_graph;
/// Exact-graph peak-memory execution over the unchanged scalar kernel backend.
pub mod planned_scalar;
mod policy;
pub mod preprocess;
/// Model preprocess/postprocess fusion laws and 0-ULP reference certification (FSS-143).
pub mod preprocess_fusion;
/// Fused model preprocessing and dense-head postprocessing laws (FSS-143).
pub mod preprocess_postprocess_fusion;
/// Privacy-mask reprojection with conservative uncertainty margins and fail-closed drift redaction (`FSS-092`).
pub mod privacy_mask_reprojection;
pub mod reference_deployment;
/// Retained screened movie derivatives and exact local reviewer access/revocation.
pub mod review_media;
pub mod rtsp;
/// Native, scoped S3-compatible multipart writes to explicitly approved local endpoints.
pub mod s3_upload;
pub mod scalar_executor;
/// Cold-host independent scenario receipt verifier across NS-1..NS-15 media replay and mission handoff (`RC-48` / `RC-T41`).
pub mod scenario_receipt_verifier;
/// Bounded sans-I/O site manifest and probe-receipt onboarding contracts.
pub mod site;
/// Bounded measurement of recorded native protocol evidence for site onboarding.
pub mod site_probe;
mod situation;
mod situation_guard;
mod situation_sections;
mod source;
/// Second genuinely trained orthogonal-architecture `.fmpk` verifier (`MOD-SQUEEZENET11-001`, `RC-95`, `INV-055`).
pub mod squeezenet_verifier_package;
pub mod time_tolerance;
/// Model-independent parsing of private owner-supplied UniFi Protect camera and stream exports.
pub mod unifi;
/// Experimental sans-I/O direct UniFi controller negotiation reference.
pub mod unifi_direct;
/// Expected decision-loss and value-of-information (EVOI) reference scheduler (`FSS-216`).
pub mod voi_scheduler;
/// Monotone submodular VOI probe selection over partition matroids with Lagrangian shadow pricing (`RC-101`).
pub mod voi_submodular;
/// Deterministic reference `WorldEnvelope` builder, action classifier, and transition verifier (`FSS-243`).
pub mod world_envelope_builder;
/// Material-alternative and adversarial-residual world frontier generator with protected high-loss retention and shared-failure-domain accounting (`FSS-245`).
pub mod world_frontier_generator;

#[cfg(test)]
mod adapter_replay_tests;
#[cfg(test)]
mod alert_recovery_tests;
#[cfg(test)]
mod alert_tests;
#[cfg(test)]
mod bundle_tests;
#[cfg(test)]
mod context_binding_tests;
#[cfg(test)]
mod executor_activity_tests;
#[cfg(test)]
mod hydration_tests;
#[cfg(test)]
mod meaningful_delta_tests;
#[cfg(test)]
mod model_receipt_tests;
#[cfg(test)]
mod model_tests;
#[cfg(test)]
mod outcome_tests;
#[cfg(test)]
mod policy_tests;
#[cfg(test)]
mod reference_deployment_tests;
#[cfg(test)]
mod situation_guard_tests;
#[cfg(test)]
mod situation_sections_tests;
#[cfg(test)]
mod situation_tests;
#[cfg(test)]
mod tests;

pub use adapter_aosu::{
    ADP_AOSU_CAPABILITIES, ADP_AOSU_CURRENT_STATE, ADP_AOSU_GENERATION,
    ADP_AOSU_MAX_BANDWIDTH_BYTES_PER_SEC, ADP_AOSU_MAX_BUFFER_FRAMES, ADP_AOSU_PROMOTION_GATE,
    ADP_AOSU_PROTOCOL_PROFILE, ADP_AOSU_REQUEST_TIMEOUT_NS, ADP_AOSU_ROW_ID, ADP_AOSU_RUNTIME_ID,
    ADP_AOSU_SURFACE, ADP_AOSU_TIER, adapter_identity as adp_aosu_adapter_identity,
};
pub use adapter_compatibility::{
    AdapterCompatibilityRegistry, MAX_ADAPTER_COMPAT_REGISTRY_ENTRIES, MAX_ADAPTER_COMPAT_SEEN_IDS,
};
pub use adapter_dji_flip::{
    ADP_DJI_FLIP_CAPABILITIES, ADP_DJI_FLIP_CURRENT_STATE, ADP_DJI_FLIP_GENERATION,
    ADP_DJI_FLIP_PROMOTION_GATE, ADP_DJI_FLIP_PROTOCOL_PROFILE, ADP_DJI_FLIP_ROW_ID,
    ADP_DJI_FLIP_RUNTIME_ID, ADP_DJI_FLIP_SURFACE, ADP_DJI_FLIP_TIER,
    adapter_identity as adp_dji_flip_adapter_identity,
};
pub use adapter_insta_link::{
    ADP_INSTA_LINK_CAPABILITIES, ADP_INSTA_LINK_CURRENT_STATE, ADP_INSTA_LINK_GENERATION,
    ADP_INSTA_LINK_PROMOTION_GATE, ADP_INSTA_LINK_PROTOCOL_PROFILE, ADP_INSTA_LINK_ROW_ID,
    ADP_INSTA_LINK_RUNTIME_ID, ADP_INSTA_LINK_SURFACE, ADP_INSTA_LINK_TIER,
    adapter_identity as adp_insta_link_adapter_identity,
};
pub use adapter_onvif_m::{
    ADP_ONVIF_M_CAPABILITIES, ADP_ONVIF_M_CURRENT_STATE, ADP_ONVIF_M_GENERATION,
    ADP_ONVIF_M_PROMOTION_GATE, ADP_ONVIF_M_PROTOCOL_PROFILE, ADP_ONVIF_M_ROW_ID,
    ADP_ONVIF_M_RUNTIME_ID, ADP_ONVIF_M_SURFACE, ADP_ONVIF_M_TIER,
    adapter_identity as adp_onvif_m_adapter_identity,
};
pub use adapter_onvif_t::{
    ADP_ONVIF_T_CAPABILITIES, ADP_ONVIF_T_CURRENT_STATE, ADP_ONVIF_T_GENERATION,
    ADP_ONVIF_T_PROMOTION_GATE, ADP_ONVIF_T_PROTOCOL_PROFILE, ADP_ONVIF_T_ROW_ID,
    ADP_ONVIF_T_RUNTIME_ID, ADP_ONVIF_T_SURFACE, ADP_ONVIF_T_TIER,
    adapter_identity as adp_onvif_t_adapter_identity,
};
pub use adapter_replay::{
    ADP_REPLAY_CURRENT_STATE, ADP_REPLAY_GENERATION, ADP_REPLAY_GOLDEN_AUDIT_HASH,
    ADP_REPLAY_GOLDEN_STATE_ROOT, ADP_REPLAY_MAX_PACKET_BYTES, ADP_REPLAY_MAX_PACKETS,
    ADP_REPLAY_MAX_TOTAL_BYTES, ADP_REPLAY_PROMOTION_GATE, ADP_REPLAY_PROTOCOL_PROFILE,
    ADP_REPLAY_ROW_ID, ADP_REPLAY_SURFACE, ADP_REPLAY_TIER, DEFAULT_MAX_ROLLBACK_SNAPSHOT_BYTES,
    DEFAULT_MAX_ROLLBACK_SNAPSHOT_OBJECTS, ERR_ADAPTER_REPLAY_DIVERGED, ERR_REPLAY_DIVERGED,
    MAX_SCOPED_DIR_ATTEMPTS, NoReplayAdmission, ReplayAdapter, ReplayAdapterConfig,
    ReplayAdapterError, ReplayAdmission, ReplayAdmissionError, ReplayAuditRecord, ReplayCx,
    ReplayDivergence, ReplayExecutionOutput, ReplayExecutionRequest, ReplayIoAuthority,
    ReplayLifecycleState, ReplayTerminalStatus, ScopedLedgerDir, compute_audit_hash,
};
pub use adapter_rtsp_row::{
    ADP_RTSP_CAPABILITIES, ADP_RTSP_CURRENT_STATE, ADP_RTSP_GENERATION, ADP_RTSP_PROMOTION_GATE,
    ADP_RTSP_PROTOCOL_PROFILE, ADP_RTSP_ROW_ID, ADP_RTSP_RUNTIME_ID, ADP_RTSP_SURFACE,
    ADP_RTSP_TIER, adapter_identity as adp_rtsp_adapter_identity,
};
pub use adapter_s3_import::{
    ADP_S3_CAPABILITIES, ADP_S3_CURRENT_STATE, ADP_S3_GENERATION, ADP_S3_PROMOTION_GATE,
    ADP_S3_PROTOCOL_PROFILE, ADP_S3_ROW_ID, ADP_S3_RUNTIME_ID, ADP_S3_SURFACE, ADP_S3_TIER,
    adapter_identity as adp_s3_adapter_identity,
};
pub use adapter_uvc::{
    ADP_UVC_CAPABILITIES, ADP_UVC_CURRENT_STATE, ADP_UVC_GENERATION, ADP_UVC_PROMOTION_GATE,
    ADP_UVC_PROTOCOL_PROFILE, ADP_UVC_ROW_ID, ADP_UVC_RUNTIME_ID, ADP_UVC_SURFACE, ADP_UVC_TIER,
    adapter_identity as adp_uvc_adapter_identity,
};
pub use adapter_wyze::{
    ADP_WYZE_CAPABILITIES, ADP_WYZE_CURRENT_STATE, ADP_WYZE_GENERATION,
    ADP_WYZE_MAX_BANDWIDTH_BYTES_PER_SEC, ADP_WYZE_MAX_BUFFER_FRAMES, ADP_WYZE_PROMOTION_GATE,
    ADP_WYZE_PROTOCOL_PROFILE, ADP_WYZE_REQUEST_TIMEOUT_NS, ADP_WYZE_ROW_ID, ADP_WYZE_RUNTIME_ID,
    ADP_WYZE_SURFACE, ADP_WYZE_TIER, adapter_identity as adp_wyze_adapter_identity,
};
pub use agent_session::{
    ReferenceSessionError, ReferenceSessionLimits, ReferenceSessionStore, ResolvedSessionHandle,
    SessionAlias, SessionBindingRequest, SessionRefresh,
};
pub use alert::{
    ALERT_COOPERATIVE_CANCEL_REASON, ALERT_COOPERATIVE_CANCEL_STAGES, AlertDispatchTimes,
    MAX_ALERT_HEALTH_OBJECT_BYTES, PrepareAlertParams, ProviderDispatch, ProviderFailureReceipt,
    ProviderObservationReceipt, REFERENCE_ALERT_TERMINAL_PREDICATE, ReferenceAlertPlan,
    ReferenceAlertProvider, ReferenceProviderBehavior, alert_cancel_proof,
    alert_cooperative_cancel_proof, check_alert_historical_health,
    committed_reference_policy_action, dispatch_reference_alert, observe_reference_alert,
    prepare_reference_alert, reconcile_failed_reference_alert, reconcile_reference_alert,
    rehydrate_reference_alert_plan, verify_reference_alert,
};
pub use bundle::{ReplayBundle, ReplayBundleError, ReplayCursor};
pub use calibration::{
    CalibrationError, CalibrationLifecycle, CalibrationLifecycleState, CalibrationSample,
    CameraIntrinsics, DistortionModel, Fixed64, IntrinsicsCertificate,
    IntrinsicsCertificateBuilder, IntrinsicsCovariance, IntrinsicsResidual,
    MAX_CALIBRATION_SAMPLES, MAX_CERTIFICATE_ID_BYTES, MAX_IMAGE_DIMENSION_PX,
    MAX_REPROJECTION_TOLERANCE_UPX, MICRO_UNIT_SCALE, MIN_CALIBRATION_SAMPLES,
};
pub use capture::{
    ReferenceCapture, ReferenceCaptureReceipt, SourceFaultSchedule, run_reference_capture,
    run_reference_capture_with_clock, run_reference_capture_with_source,
};
pub use clock::{MAX_SKEW_PPM, VirtualClock};
pub use clock_sync::{
    ClockOffsetSkewEstimator, ClockSyncEstimate, EstimatorConfig, EstimatorState, SyncFitResidual,
    TimeSyncSample,
};
pub use context_binding::{
    BoundReferenceSituationPublication, ReferenceContextBindingError,
    ReferenceExpansionBindingSpec, seal_bound_reference_publication_handoff,
};
pub use decode::{
    DecodedImage, JPEG_DECODER_GENERATION, JPEG_DECODER_GENERATION_NUMERIC, JpegDecodeError,
    JpegDecodeLimits, JpegSubsampling, decode_baseline_jpeg,
};
pub use delivery::{
    DeliveryContinuity, DeliveryDirective, DeliveryMutation, DeliveryPacket, DeliveryPlan,
    MAX_DELIVERY_DIRECTIVES,
};
pub use doctor::{
    DoctorAffordance, DoctorCheck, DoctorFinding, DoctorIo, DoctorLimits, DoctorReport,
    DoctorSeverity, DoctorValue, DoctorVerdict, inspect_deployment, inspect_deployment_with,
};
pub use durable_effect::{
    DurableEffectError, DurableEffectJournal, EFFECT_CUSTODY_BINDING_RECORD_KIND,
    EFFECT_TRANSITION_RECORD_KIND, EFFECT_TRANSITION_V2_RECORD_KIND,
    EFFECT_TRANSITION_V3_RECORD_KIND, EffectJournalCustodyBinding, EffectJournalInspection,
    EffectJournalStatus, IndeterminateOperationInfo, LedgeredObligation,
    MAX_EFFECT_CUSTODY_BINDING_BYTES, NATIVE_NOTIFICATION_CUSTODY_NAMESPACE, ObligationCounts,
    ObligationLedgerState, PendingLedgerObligation, RESTART_RECONCILIATION_PENDING_OBSERVATION,
};
pub use encoded_fixture::{
    ContainerFormat, EncodedCameraGenerator, EncodedCameraSpec, EncodedFixtureError,
    EncodedFixtureKind, EncodedFrameFixture, FrameType, MAX_FIXTURE_FRAMES,
    MAX_FIXTURE_PAYLOAD_BYTES, MAX_FRAME_HEIGHT, MAX_FRAME_WIDTH, MAX_KEYFRAME_CADENCE,
    MIN_KEYFRAME_CADENCE, VideoCodec,
};
pub use error::ReferenceError;
pub use extrinsics::{
    ExtrinsicsCertificate, ExtrinsicsCertificateBuilder, ExtrinsicsCorrespondence,
    ExtrinsicsCovariance, ExtrinsicsError, ExtrinsicsLifecycle, ExtrinsicsLifecycleState,
    ExtrinsicsResidual, ExtrinsicsSolveRequest, ExtrinsicsSolver, MAX_EXTRINSICS_CORRESPONDENCES,
    MAX_EXTRINSICS_REPROJECTION_TOLERANCE_UPX, MIN_EXTRINSICS_CORRESPONDENCES,
    ReferenceExtrinsicsSolver, RigidTransform3D, solve_extrinsics,
};
/// Journal append phase named by [`ReferenceDeployment::fail_ledger_append_after_phase`].
pub use fss_ledger::AppendPhase;
/// Crash-classifying journal primitives, re-exported so the laboratory's durable simulated
/// provider record is written and read with the same framing as the deployment journals
/// (fss-2h5zq.15).
pub use fss_ledger::{
    IncompleteTailPolicy, Journal, JournalError, RepairError, inspect as inspect_journal,
};
pub use hydration::{
    PublishedSourceReader, ReferenceHydrationCatalog, ReferenceHydrationLimits,
    SOURCE_OBJECT_CONTENT_TYPE, SourceHydrationError, SourceObjectBinding,
};
pub use ingest::{
    ADP_FILE_GENERATION, ADP_FILE_ROW_ID, AnnexBAccessUnit, AnnexBError, AnnexBLimits, AnnexBNal,
    AnnexBScan, CEILING_MAX_NAL_BYTES, CaptureHint, DEFAULT_CHUNK_BYTES, DEFAULT_MAX_AUS,
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_NAL_BYTES, DEFAULT_MAX_NALS, DetectedFileFormat,
    FILE_IMPORT_MANIFEST_SCHEMA, FileFormatHint, FileImportManifest, FileIngestAdapter,
    FileIngestError, FileIngestLimits, FileIngestOutcome, FileIngestReceipt, FileIngestRequest,
    FileOmissionSpan, JpegFinding, JpegFrameSpan, JpegProcess, JpegScan, JpegSofInfo,
    JpegSplitError, MjpegLimits, OmissionReason, OmissionSpan, SegmentSpan, SourceSpan,
    compute_import_identity, default_adapter_identity, fetch_segment_bytes, sniff_format,
    split_annexb, split_jpeg_stream,
};
pub use meaningful_delta::{
    classify_reference_meaningful_delta, classify_reference_meaningful_delta_in_lineage,
};
pub use model::{
    ADR_0004_ID, ADR_0004_TITLE, CorroboratedModelFinding, CorroborationStatus,
    MAX_CORROBORATION_SOURCES, MAX_DETECTIONS_PER_OUTPUT, MAX_EMBEDDING_DIM, MAX_FAULT_REASON_LEN,
    MAX_INPUT_PAYLOAD_BYTES, MAX_MOCK_MODEL_RESULT_BYTES, MAX_MODEL_GENERATION_BYTES,
    MOCK_MODEL_RESULT_DOMAIN, MockAbstentionReason, MockDetection, MockEmbedding,
    MockExecutorOutcome, MockModelError, MockModelExecutor, MockModelFaultSchedule,
    MockModelOutcome, MockModelOutput, MockModelResult, MockModelScript, MockModelSpec,
    MockOutputDigestRequest, MockSemanticLabel, ModelGenerationDescriptor, analyse_mock_capsule,
    compare_model_embeddings, compare_model_scores, compute_output_digest,
    encode_coord_to_basis_point, evaluate_corroboration, execute_mock_model, fuse_model_embeddings,
    fuse_model_scores, is_latest_generation,
};
pub use model_receipt::{
    BackendDescriptor, ERR_EXEC_OUTPUT_BINDING, MODEL_EXECUTION_RECEIPT_DOMAIN,
    ModelInvocationReceipt, ReceiptBudget, ReceiptDigest, ReceiptOutcome, ReceiptRecordContext,
    ReceiptUsage, ReceiptVerificationError, compute_decision_path_digest,
    compute_execution_plan_digest, compute_numeric_policy_digest, compute_operator_trace_chain,
    compute_output_root, compute_postprocess_program_digest, compute_preprocess_program_digest,
    execute_and_record_receipt,
};
pub use optimized_executor::{
    AppliedRewrite, DispatchClass, DispatchReason, ExecThreads, ExecThreadsError,
    FUSED_SILU_CONSUMER_LABEL, Focus2x2Match, FusionRewriteReceipt, FusionRuleKind,
    KERNEL_DISPATCH_RECEIPT_DOMAIN, KernelBackend, MAX_EXEC_THREADS, NodeDispatchDecision,
    OptimizedGraph, OptimizedQuantGraph, OptimizedRunReport, QuantExecMode, QuantExecOutcome,
    QuantFallbackReason, QuantScratchArena, SCALAR_REFERENCE_DIRECT_LABEL, StaticDispatchReceipt,
    analyze_egraph_fusions, fold_conv_batchnorm_weights, run_focus_2x2, silu_fast_simd8,
    silu_fast_simd16,
};
pub use outcome::{
    ALERT_OUTCOME_FAMILY, ReferenceAlertOutcome, ReferenceAlertOutcomeReceipt,
    publish_reference_alert_outcome,
};
pub use packet_fault::{
    DeterministicFaultPrng, FaultInjectionJournal, FaultRule, FaultStreamItem,
    InjectedFaultEvidence, InjectedGapWitness, MAX_BUFFER_CAPACITY, MAX_DUPLICATE_COPIES,
    MAX_GAP_LENGTH, MAX_REORDER_WINDOW, MAX_SCHEDULE_RULES, PacketFaultError, PacketFaultInjector,
    PacketFaultSchedule, ScheduledGap, SequencedPacket, StochasticFaultProfile, inject_packets,
    inject_stream,
};
pub use policy::{
    CALIBRATED_UNKNOWN_PRESENCE_POLICY, COVERAGE_ANALYSIS_INCOMPLETE,
    COVERAGE_WITNESS_NOT_CERTIFYING, CalibratedModelObservation, CalibratedPolicyDecision,
    ReferenceEventReceipt, ReferenceModelObservation, ReferenceModelResult, ReferencePolicyAction,
    ReferencePolicyDecision, ZoneEntryCorroboration, ZoneEntryWitness, evaluate_unknown_presence,
    evaluate_unknown_presence_calibrated, evaluate_unknown_presence_over_coverage,
    evaluate_zone_entry_corroboration, policy_decision_path, publish_reference_event,
};
pub use reference_deployment::{
    DEPLOYMENT_CANCEL_STAGES, DEPLOYMENT_LAYOUT_FILENAME, DEPLOYMENT_LAYOUT_FORMAT_VERSION,
    DEPLOYMENT_LAYOUT_SCHEMA, DeploymentLayout, DeploymentLimits, HostLayoutIo, LayoutIo,
    RecoveryAction, RecoveryReceipt, ReferenceDeployment, StagedManifestHandle,
    write_layout_atomic,
};
pub use rtsp::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_HEADERS, DEFAULT_MAX_INTERLEAVED_BYTES,
    DEFAULT_MAX_LINE_BYTES, MAX_BASE64_INPUT_BYTES, MAX_SDP_LINE_BYTES, MAX_SDP_LINES,
    REDACTED_CREDENTIAL, RtspError, RtspEvent, RtspHeader, RtspHeaders, RtspLimits, RtspMethod,
    RtspParser, RtspRequest, RtspResponse, RtspTransport, SdpError, SdpMedia, SdpSession,
    decode_base64, parse_sdp, parse_sdp_bytes,
};
pub use scalar_executor::{
    ChannelTransform, ExecBudget, ExecError, ExecOutcome, NodeOutputDigest, PreprocessProgram,
    ScalarExecCx, ScalarExecutor, deterministic_exp_f32, deterministic_sigmoid_f32,
};
pub use situation_guard::{
    CAPABILITY_EFFECT_RECONCILE, EFFECT_RECONCILE_AFFORDANCE, EFFECT_STATUS_AFFORDANCE,
    EffectCellKind, ReferenceSituation, ReferenceSituationRequest, compile_reference_situation,
    compile_reference_situation_with_durable_journal,
    compile_reference_situation_with_operation_receipt, seal_reference_handoff,
};
pub use situation_sections::{
    RedundancyRecord, ReferenceProjectionSpec, ReferenceSituationPublication, SourceOmission,
    SourceOmissions, compile_reference_situation_publication,
    compile_reference_situation_publication_with_operation_receipt, latest_reference_publication,
    project_reference_situation, project_reference_situation_with_source_omissions,
    record_reference_publication, seal_reference_publication_handoff,
};
pub use source::{
    MAX_VIRTUAL_PACKET_BYTES, MAX_VIRTUAL_PACKETS, SourcePacket, VirtualCameraSpec, VirtualSource,
    generate_source, generate_source_with_clock,
};
pub use time_tolerance::{
    AssociationDecision, ClockSyncState, ERR_CLOCK_UNCERTAIN_001, EnforcementOutcome,
    ExceedanceConsequence, FORMAL_010_THEOREM_TAG, OperationTimeTolerance, RequiredClockEvidence,
    SourceTimeEvidence, SourceTimeEvidenceBuilder, SourceTimeEvidenceParams,
    TimeSensitiveOperation, TimeToleranceError, TimeUncertaintyBudget, UncertaintySources,
    evaluate_cross_camera_association,
};

pub(crate) use delivery::DeliveryTrace;
pub(crate) use source::SourceTrace;

/// Compare a presented approval or opaque credential handle with its bound
/// identity. The public algorithm and laboratory tags are part of equality.
fn matches_authority_digest(
    expected: fss_core::ContentDigest,
    presented: fss_core::ContentDigest,
) -> bool {
    expected.algorithm() == presented.algorithm()
        && expected.is_laboratory() == presented.is_laboratory()
        && fss_vault::constant_time_eq(&expected.bytes(), &presented.bytes())
}
