#![forbid(unsafe_code)]
//! Mechanically witness-derived `fss capabilities --json` surface (`RC-98`, `RC-T91`, Alien A1).
//!
//! Describes in-tree features separately from deployment grants and release evidence.
//!
//! ## Guarantees
//! - The registry identifies source owners. Inclusion alone does not demonstrate dispatch.
//! - Output arrays (`qualified`, `implemented`, `partial`, `not_implemented`) are canonically
//!   sorted lexicographically for byte-identical determinism across platforms.
//! - A caller-provided digest never promotes a feature. The runtime has no verified DSR
//!   receipt input. Release qualification belongs to the controlled native lanes.

use std::collections::BTreeSet;

use fss_core::build_provenance::BuildProvenance;

/// Honest implementation tier of one capability entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapabilityTier {
    /// Implemented in-tree (unqualified until clean-tree `scripts/qualify.sh` receipt binds it).
    Implemented,
    /// Partially implemented with explicit scope caveats.
    Partial,
    /// Explicitly not implemented (fail-closed refusal on invocation).
    NotImplemented,
}

/// One mechanically registered capability entry backed by a compile-time symbol witness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityWitnessEntry {
    /// Stable capability identifier exported in `fss capabilities --json`.
    pub id: String,
    /// Implementation tier.
    pub tier: CapabilityTier,
    /// Checked reference or test symbol. Empty for an explicitly unavailable implementation.
    pub witness_symbol: &'static str,
}

/// Unverified lookup information for a possible qualification receipt.
/// Neither the underlying bytes nor the authority to attest are present here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QualificationReceiptCandidate {
    /// Clean-tree Merkle digest the qualification lane actually ran against.
    pub git_tree_sha256: String,
    /// SHA-256 digest of the retained `qualification-receipt.json`.
    pub receipt_sha256: String,
    /// Capability IDs attested by the qualification receipt.
    pub attested_capabilities: Vec<String>,
}

// One source of membership for both projections. A test path is a place to
// check the claim, never a claim that the test ran on the current platform.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Trace {
    scope: &'static str,
    symbol: &'static str,
    input: &'static str,
    observable: &'static str,
    consumer: &'static str,
    falsifier: &'static str,
    check: &'static str,
}

type DroGuard = fn(
    String,
    &[fss_reference::dro_scm_guard::DroWorldPoint],
    fss_reference::dro_scm_guard::DroGuardConfig,
) -> fss_reference::dro_scm_guard::DroTailCertificate;

macro_rules! linked {
    ($entry:path $(=> $signature:ty)?, $input:literal, $observable:literal, $consumer:literal, $falsifier:literal, $check:literal $(,)?) => {{
        // Refer to the same item that will be named in the result. A stale
        // spelling or a removed feature must fail compilation.
        let _ $(: $signature)? = $entry;
        Trace {
            scope: "library",
            symbol: stringify!($entry),
            input: $input,
            observable: $observable,
            consumer: $consumer,
            falsifier: $falsifier,
            check: $check,
        }
    }};
}

// These dependencies are deliberately absent from the CLI's production graph.
macro_rules! fixture {
    ($entry:path, $input:literal, $observable:literal, $consumer:literal, $falsifier:literal, $check:literal $(,)?) => {{
        #[cfg(test)]
        let _ = $entry;
        Trace {
            scope: "fixture",
            symbol: stringify!($entry),
            input: $input,
            observable: $observable,
            consumer: $consumer,
            falsifier: $falsifier,
            check: $check,
        }
    }};
}

macro_rules! unavailable {
    ($input:literal, $observable:literal, $consumer:literal, $falsifier:literal, $check:literal $(,)?) => {
        Trace {
            scope: "unavailable",
            symbol: "",
            input: $input,
            observable: $observable,
            consumer: $consumer,
            falsifier: $falsifier,
            check: $check,
        }
    };
}

/// Builds the full mechanically witness-derived capability table.
#[must_use]
pub fn capability_witness_table(
    domains: usize,
    verbs: usize,
    native: usize,
    delegated: usize,
    hybrid: usize,
    implemented_graphs: usize,
    registered_graphs: usize,
) -> Vec<CapabilityWitnessEntry> {
    declarations(
        domains,
        verbs,
        native,
        delegated,
        hybrid,
        implemented_graphs,
        registered_graphs,
    )
    .into_iter()
    .map(|(entry, _)| entry)
    .collect()
}

fn declarations(
    domains: usize,
    verbs: usize,
    native: usize,
    delegated: usize,
    hybrid: usize,
    implemented_graphs: usize,
    registered_graphs: usize,
) -> Vec<(CapabilityWitnessEntry, Trace)> {
    let mut entries = Vec::new();
    let mut push = |id: String, tier: CapabilityTier, trace: Trace| {
        entries.push((
            CapabilityWitnessEntry {
                id,
                tier,
                witness_symbol: trace.symbol,
            },
            trace,
        ));
    };

    // Implemented (unqualified until clean-HEAD qualification receipts are retained).
    for (id, sym) in [
        (
            "affine_budget_conservation_monoid:9d_double_entry_escrow",
            linked!(
                fss_runtime::affine_escrow::EscrowLedger::conservation_residual,
                "Lease identity and nine granted budgets",
                "Conserved journal balances",
                "Escrow reconciliation",
                "Repeated settlement credits a lease twice",
                "crates/fss-cli/tests/rc_t83_affine_budget_conservation.rs"
            ),
        ),
        (
            "agent_event_hydration_cli_mcp:durable_exact_h0_h3_redacted_visual",
            linked!(
                crate::event_hydration_query_cmd::execute_event_hydration_query,
                "Pinned descriptor, hydration level and current grant",
                "Priced projected evidence",
                "AOP-005 query reply",
                "A withdrawn visual grant still returns pixels",
                "crates/fss-cli/tests/hydration_h2_h3_contract.rs"
            ),
        ),
        (
            "agent_follow_durable_local:explicit_ack_adjacent_journal_prefixes",
            linked!(
                crate::follow_cmd::execute_follow,
                "Subscription, last acknowledgement and history anchor",
                "Exact next delta page",
                "Durable subscription cursor",
                "A lost acknowledgement skips an urgent transition",
                "crates/fss-cli/tests/follow_subscription_cli_contract.rs"
            ),
        ),
        (
            "agent_operations_cli:all_14_registered_fss1_operations",
            linked!(
                crate::fss_cmd::execute_live_fss_with_exit,
                "Registered fss/1 command and current authority",
                "Operation envelope and exit identity",
                "Local agent",
                "An operation executes with a different request identity",
                "crates/fss-cli/tests/mcp_14_ops_adversarial_e2e.rs"
            ),
        ),
        (
            "agent_orient_explain_follow_cli",
            linked!(
                crate::orient_cmd::execute_orient,
                "Deployment with an exact view and budget",
                "Situation anchor and priced next reads",
                "Explanation and follow requests",
                "An expired anchor resolves to current data silently",
                "crates/fss-cli/tests/orient_cli_contract.rs"
            ),
        ),
        (
            "agent_protocol_transport:tls13_mtls_ocap_session_typed",
            linked!(
                fss_daemon::remote_agent::RemoteAgentClient::connect_mtls,
                "Isolated enrolled peer and explicit capability",
                "Typed remote session",
                "Remote operation dispatcher",
                "An unconfigured peer establishes a session",
                "crates/fss-daemon/tests/rc_t89_remote_tls_and_tuya.rs"
            ),
        ),
        (
            "agent_query_cli_mcp:bounded_committed_event_records",
            linked!(
                crate::query_cmd::execute_query,
                "Committed deployment events and a bounded query",
                "Exact projected records",
                "CLI and stdio query response",
                "An uncommitted event appears in a result",
                "crates/fss-cli/tests/query_surface_contract.rs"
            ),
        ),
        (
            "agent_report_catalog_cli_mcp:native_model_invocation_metadata",
            linked!(
                crate::report_catalog_query_cmd::execute_report_catalog_query,
                "Native invocation receipts and admitted site",
                "Model and generation metadata",
                "Report catalog reader",
                "A removed invocation retains a positive catalog entry",
                "crates/fss-cli/tests/report_catalog_query_cli_contract.rs"
            ),
        ),
        (
            "agent_report_catalog_cli_mcp:retained_detector_zone_metadata",
            linked!(
                crate::report_catalog_query_cmd::execute_report_catalog_query,
                "Retained detector and zone reports",
                "Bound report identities",
                "Report catalog reader",
                "The same identifier at a foreign site resolves",
                "crates/fss-cli/tests/report_catalog_query_cli_contract.rs"
            ),
        ),
        (
            "agent_session_cli:open_handoff_resume",
            linked!(
                crate::session_cmd::execute_session,
                "Site, principal and prior capsule",
                "Session or exact resume refusal",
                "Session journal",
                "A stale handoff advances current state",
                "crates/fss-cli/tests/session_cli_contract.rs"
            ),
        ),
        (
            "agent_session_mcp:open_handoff_resume",
            linked!(
                crate::session_cmd::execute_session,
                "Server-bound principal and site",
                "Handoff and resume envelopes",
                "Stdio session client",
                "A second caller silently takes over the session",
                "crates/fss-cli/tests/mcp_session_lifecycle_contract.rs"
            ),
        ),
        (
            "agent_tracks_query_cli_mcp:source_verified_matched_observations",
            linked!(
                crate::tracks_query_cmd::execute_tracks_query,
                "Current retained observation sources",
                "Matched track observations",
                "Tracks query reader",
                "A deleted source is returned as currently verified",
                "crates/fss-cli/tests/tracks_query_cli_contract.rs"
            ),
        ),
        (
            "asupersync_runtime_crate:unqualified",
            linked!(
                fss_runtime::dpor_lab::schedule_trace_digest,
                "Deterministic laboratory schedule",
                "Replayable transition digest",
                "Schedule explorer",
                "Reordered dependent transitions keep the same trace",
                "crates/fss-runtime/tests/rc_t87_asupersync_purity_dpor.rs"
            ),
        ),
        (
            "atp_raptorq_por_replication_and_deletion_closure:tls13_wired_unqualified",
            linked!(
                fss_daemon::AtpArchiveReplicationCoordinator::replicate_over_tls13,
                "Immutable pack and explicitly configured lab replica",
                "Replication receipt",
                "Local eviction guard",
                "Eviction proceeds without sufficient retrievability",
                "crates/fss-daemon/tests/atp_raptorq_por_tls13_e2e.rs"
            ),
        ),
        (
            "calibrated_evidence_fusion:milliban_llr_common_cause_hulls_wilson_calibration",
            linked!(
                fss_fusion::fuse,
                "Generation-matched calibration and failure domains",
                "Decision and excluded evidence",
                "Fusion receipt",
                "A duplicated common cause creates a second independent vote",
                "crates/fss-fusion/tests/fusion_contract.rs"
            ),
        ),
        (
            "cloud_archive:chacha20_poly1305_aead_packfile_s3_sigv4_multipart_restore",
            linked!(
                fss_pack::archive_sealed_pack,
                "Sealed pack and selected cold storage policy",
                "Cold pack manifest",
                "Archive restore reader",
                "A partial upload becomes restorable",
                "crates/fss-cli/tests/archive_s3_restore_process.rs"
            ),
        ),
        (
            "coverage_single_points:alg_bridge_dom_gh_dbsp_wired_unqualified",
            linked!(
                fss_reference::coverage_graph::read_coverage_single_points,
                "Admitted coverage projection and graph budget",
                "Coverage bottlenecks and witnesses",
                "Graph single points reply",
                "Removing a sole supporting edge changes no result",
                "crates/fss-cli/tests/graph_single_points_cli_contract.rs"
            ),
        ),
        (
            "daemon_asupersync_regions:structured_regions_and_cancellation_wired",
            linked!(
                fss_daemon::regions::DaemonRegionTree::spawn_sensor_region,
                "Supervisor region, sensor and generation",
                "Child region and drain receipt",
                "Daemon shutdown verification",
                "Shutdown finalizes before the child drains",
                "crates/fss-daemon/tests/daemon_supervisor_contract.rs"
            ),
        ),
        (
            "daemon_live_search_dbsp_provenance:zset_polynomial_invalidation",
            linked!(
                fss_daemon::live_search::DaemonLiveSearchEngine::ingest_committed_batch,
                "Verified batch and search position",
                "Provenance delta",
                "Live search index",
                "Withdrawal leaves a current positive hit",
                "crates/fss-cli/tests/rc_t85_live_search_memory.rs"
            ),
        ),
        (
            "daemon_supervisor_and_ipc:asupersync_supervisor_and_ipc_unqualified",
            linked!(
                fss_daemon::DaemonSupervisor::start,
                "Admitted manifest and deployment roots",
                "Supervisor state",
                "Local control endpoint",
                "A second writer acquires the same deployment",
                "crates/fss-daemon/tests/daemon_supervisor_contract.rs"
            ),
        ),
        (
            "deployment_doctor",
            linked!(
                fss_reference::doctor::inspect_deployment,
                "Existing read-only deployment",
                "Typed diagnostic findings",
                "Doctor report",
                "A missing root is silently initialized",
                "crates/fss-cli/tests/doctor_real_root.rs"
            ),
        ),
        (
            "detector_cascade:watch_corroborate_gate_selected_frames",
            linked!(
                fss_reference::ingest::detector_cascade::DetectorCascade::run,
                "Source-bound frames, detector generation and allowance",
                "Cascade receipt",
                "Watch and corroboration evaluation",
                "An unselected frame contributes a detection",
                "crates/fss-cli/tests/detector_cascade_cli_contract.rs"
            ),
        ),
        (
            "dro_cvar_and_causal_scm_alert_guard",
            linked!(
                fss_reference::dro_scm_guard::evaluate_dro_cvar_guard => DroGuard,
                "Bounded alternatives and guard policy",
                "Tail-risk certificate",
                "Advisory decision review",
                "A protected high-loss alternative disappears",
                "crates/fss-cli/tests/rc_t95_dro_cvar_and_causal_scm.rs"
            ),
        ),
        (
            "durable_ledger_root_last_publication",
            linked!(
                fss_publication::LedgeredRootPublisher::publish_and_commit,
                "Verified children and proposed root",
                "Ledgered root receipt",
                "Reopened publication ledger",
                "A cut exposes a root without its children",
                "crates/fss-publication/tests/authority_custody_contract.rs"
            ),
        ),
        (
            "event_evaluation_harness",
            linked!(
                fss_reference::evaluation::evaluate,
                "Labelled opportunity windows and predicted events",
                "Event matches and denominators",
                "Evaluation report",
                "Replaying one event increases independent matches",
                "crates/fss-cli/tests/evaluation_cli.rs"
            ),
        ),
        (
            "file_import_custody:annexb,hevc,mjpeg,rtpplay",
            linked!(
                fss_reference::ingest::FileIngestAdapter::ingest,
                "Recorded bytes and explicit format and clock basis",
                "Import identity and source roots",
                "Retained file reader",
                "A changed segment opens under its previous identity",
                "crates/fss-cli/tests/file_cli_contract.rs"
            ),
        ),
        (
            "fmp4_remux_avc_hevc",
            linked!(
                fss_container::HevcMuxer::fragment,
                "Timed pictures and matching parameter sets",
                "Fragment with source mappings",
                "Media export reader",
                "A sample maps to the wrong input picture",
                "crates/fss-container/tests/hevc_remux_contract.rs"
            ),
        ),
        (
            "foreground_and_learned_detection_reference",
            linked!(
                fss_reference::ingest::recorded_watch::WatchReport::analyze_with_detector,
                "Recorded import, detection contract and watch policy",
                "Selected candidates",
                "Watch report",
                "A gap is interpreted as a negative detection",
                "crates/fss-cli/tests/watch_stream_detector_cli.rs"
            ),
        ),
        (
            "h264_baseline_main_high_decode",
            linked!(
                fss_reference::ingest::recorded_decode::h264::decode_h264_range,
                "Progressive 4:2:0 AVC range with parameter sets",
                "Decoded pictures and receipts",
                "Recorded decoder",
                "The decoded picture differs from the pinned oracle",
                "crates/fss-cli/tests/h264_decode_cli_contract.rs"
            ),
        ),
        (
            "h264_h265_chroma_rgb:bt709_hd_bt601_sd",
            linked!(
                fss_reference::ingest::recorded_decode::h264::RecordedH264Frame::to_rgb,
                "Admitted luma, chroma and colorimetry",
                "Masked RGB buffer",
                "RGB detector input",
                "Equal luma hides different chroma in the result",
                "crates/fss-cli/tests/file_video_stream_cli.rs"
            ),
        ),
        (
            "h265_ingest_wiring",
            linked!(
                fss_reference::ingest::hevc_annexb::split_hevc_annexb,
                "Retained Annex B HEVC bytes",
                "Indexed access units",
                "Recording reader",
                "A damaged boundary produces a complete recording",
                "crates/fss-reference/tests/hevc_recording_contract.rs"
            ),
        ),
        (
            "h265_main10_420_decode:vui_hdr_provenance_guarded",
            linked!(
                fss_reference::ingest::recorded_decode::h265::h265_main10_decoder_identity,
                "Main10 4:2:0 and supported transfer",
                "Main10 generation and plane digests",
                "Retained decode receipt",
                "A range-extension stream is labelled Main10",
                "crates/fss-cli/tests/rc_t91_main10_and_capabilities.rs"
            ),
        ),
        (
            "h265_main_profile_decode_library:tiles_supported",
            linked!(
                fss_reference::ingest::recorded_decode::h265::decode_h265_range,
                "HEVC Main range with parameter sets",
                "Picture order and plane digests",
                "Recorded decoder",
                "Changing a reference plane leaves the same output",
                "crates/fss-cli/tests/h265_decode_cli_contract.rs"
            ),
        ),
        (
            "http_mjpeg_capture",
            linked!(
                fss_reference::ingest::http_camera::HttpCamera::connect,
                "Admitted HTTP source and finite deadline",
                "Acknowledged wire and frame receipts",
                "HTTP capture owner",
                "A truncated image counts as a complete picture",
                "crates/fss-reference/tests/http_rgb_capture.rs"
            ),
        ),
        (
            "jpeg_baseline_and_progressive_decode",
            linked!(
                fss_codec_mjpeg::decode_luma,
                "Admitted JPEG and work allowance",
                "Luma plane and decoder identity",
                "Frame reader",
                "A truncated scan returns success",
                "crates/fss-reference/tests/decode_jpeg_contract.rs"
            ),
        ),
        (
            "kalman_iou_tracking_reference",
            linked!(
                fss_reference::ingest::tracker::MultiObjectTracker::step,
                "Ordered frame detections and association gates",
                "Track assignments",
                "Camera-local observation history",
                "Removing a detection leaves a claimed match",
                "crates/fss-cli/tests/detection_tracking_cli_contract.rs"
            ),
        ),
        (
            "live_operator_view:fss_dashboard_live_uds_sse_tui_mvcc_fallback",
            linked!(
                crate::dashboard_cockpit::CockpitState::render,
                "Local snapshot with connection state",
                "Explicit live or fallback state",
                "Dashboard operator",
                "A disconnected snapshot remains labelled live",
                "crates/fss-cli/tests/dashboard_live_contract.rs"
            ),
        ),
        (
            "local_capture_archive_verify_export",
            linked!(
                crate::pack_archive_cmd::execute_pack_archive_command,
                "Sealed pack and admitted local archive",
                "Verified object inventory",
                "Archive operator",
                "An altered object passes verification",
                "crates/fss-cli/tests/archive_operator_process.rs"
            ),
        ),
        (
            "local_encrypted_secret_vault:argon2id_chacha20_zeroize",
            linked!(
                fss_vault::LocalEncryptedVault::<fss_vault::OsEntropy>::is_unlocked,
                "Locally provisioned vault and explicit grant",
                "Lock and handle state",
                "Authorized adapter",
                "A locked store reports an available handle",
                "crates/fss-vault/tests/vault_security_contract.rs"
            ),
        ),
        (
            "local_qualification_runner:fss_qualify_cli",
            linked!(
                crate::fss_cmd::execute_qualify,
                "Repository snapshot and named lane",
                "Exit and receipt summary",
                "Qualification verifier",
                "A nonzero lane exit becomes a pass",
                "tests/test_qualify_lane_wiring.py"
            ),
        ),
        (
            "mcp_reference_stdio:all_14_registered_fss1_operations_and_doctor",
            linked!(
                crate::mcp_region::TransportRegistryProjection::lookup_admitted_tool,
                "Server configuration and registered MCP tool",
                "Admitted operation identity",
                "Stdio dispatcher",
                "An unregistered tool name resolves",
                "crates/fss-cli/tests/mcp_14_ops_adversarial_e2e.rs"
            ),
        ),
        (
            "mcp_remote_authenticated_transport:tls13_mtls_ocap_crl",
            linked!(
                fss_daemon::remote_agent::RemoteAgentServer::start,
                "Explicit remote opt-in and lab trust policy",
                "Remote server readiness",
                "Library transport client",
                "The stdio executable advertises a remote listener",
                "crates/fss-daemon/tests/rc_t89_remote_tls_and_tuya.rs"
            ),
        ),
        (
            "model_free_watch_pipeline",
            linked!(
                fss_reference::ingest::recorded_watch::WatchReport::analyze,
                "Recorded camera and watch zone",
                "Bounded motion proposals",
                "Event publication preview",
                "A preview silently publishes an event",
                "crates/fss-cli/tests/watch_cli_contract.rs"
            ),
        ),
        (
            "mvcc_projection_store_and_chunked_packfiles",
            linked!(
                fss_projection_store::replay_from_batches,
                "Ordered committed batches and genesis",
                "Anchor-pinned projection",
                "Snapshot reader",
                "Replay diverges from the live projection",
                "crates/fss-projection-store/tests/mvcc_property_oracle_contract.rs"
            ),
        ),
        (
            "negative_evidence_ledger",
            linked!(
                crate::negative_evidence_cmd::execute_negative_evidence,
                "Coverage witness and proposed negative interval",
                "Qualified absence or refusal",
                "Negative evidence history",
                "A coverage gap authorizes absence",
                "crates/fss-cli/tests/negative_evidence_cli_contract.rs"
            ),
        ),
        (
            "onvif_soap_and_pullpoint",
            linked!(
                fss_daemon::poll_onvif_pullpoint_vendor_events,
                "Admitted lab endpoint and pull subscription",
                "Vendor-claimed observations",
                "ONVIF ingest",
                "A vendor label becomes an independent physical fact",
                "crates/fss-daemon/tests/real_network_and_control_e2e.rs"
            ),
        ),
        (
            "os_keychain_secret_vault:os_keychain_and_secret_service_wired",
            linked!(
                fss_vault::VaultManager::<fss_vault::OsEntropy>::used_os_kek,
                "Platform custodian and explicit vault policy",
                "Actual backend selection",
                "Vault diagnostics",
                "Fallback reports an active OS backend",
                "crates/fss-cli/tests/vault_doctor_probe_tests.rs"
            ),
        ),
        (
            "package_detection_event_publication",
            linked!(
                fss_reference::ingest::package_event::retain_package_detection,
                "Detector report with exact source and package",
                "Retained detection root",
                "Event proposal reader",
                "A changed source still supports publication",
                "crates/fss-cli/tests/slo_model_001_package_detect_contract.rs"
            ),
        ),
        (
            "privacy_masking:retained_live_and_replay_decode_owner_rectangles",
            linked!(
                fss_reference::ingest::privacy_mask::MaskBinding::apply_rgb,
                "Owner mask generation and frame dimensions",
                "Masked pixels",
                "RGB analysis",
                "A covered pixel survives masking",
                "crates/fss-cli/tests/privacy_mask_cli_contract.rs"
            ),
        ),
        (
            "privacy_raw_export_refusal:file_extract_and_rtsp_archive_export",
            linked!(
                fss_reference::ingest::privacy_mask::refuse_unmasked_source,
                "Current owner mask and an original media request",
                "Raw export refusal",
                "File and archive exporters",
                "A policy arrives after capture and raw media is released",
                "crates/fss-cli/tests/privacy_mask_cli_contract.rs"
            ),
        ),
        (
            "pure_rust_tls13_webhook_and_relay_alerts:rfc8446_hmac_ntfy_pushover_smtps",
            linked!(
                fss_reference::notify::webhook::dispatch_https_webhook,
                "Approved notification and authorized loopback receiver",
                "Delivery disposition",
                "Effect journal",
                "Lost acknowledgement is reported as delivered",
                "crates/fss-reference/tests/notify_tls_relays_contract.rs"
            ),
        ),
        (
            "quickstart_v2_layout_onboarding_and_standing_alerts",
            linked!(
                crate::quickstart_cmd::execute_quickstart,
                "Owner-supplied stream shape and selected alert policy",
                "V2 deployment and manifest",
                "Daemon restart",
                "Retry after interruption replaces an existing deployment",
                "crates/fss-cli/tests/quickstart_layout_tests.rs"
            ),
        ),
        (
            "recorded_event_publication",
            linked!(
                fss_reference::ingest::recorded_event::RecordedEventProposal::publish,
                "Reviewed proposal and expected authority anchor",
                "Committed event revision",
                "Ledger event reader",
                "An expired proposal mutates current authority",
                "crates/fss-cli/tests/watch_cli_contract.rs"
            ),
        ),
        (
            "rtp_h264_h265_depacketize",
            linked!(
                fss_packet::H264Depacketizer::push,
                "Ordered RTP stream and negotiated payload type",
                "NAL spans with gap accounting",
                "Access unit assembler",
                "A fragmented picture crosses an unreported gap",
                "crates/fss-packet/tests/avc_receiver_contract.rs"
            ),
        ),
        (
            "rtsp_interleaved_tcp_capture",
            linked!(
                fss_reference::rtsp::live_avc::LiveAvcConnection::connect,
                "Explicitly admitted interleaved TCP stream",
                "Media and source receipts",
                "Recording reader",
                "Handshake alone is counted as a decoded frame",
                "crates/fss-cli/tests/capture_rtsp_source_cli.rs"
            ),
        ),
        (
            "scalar_model_execution_safetensors",
            linked!(
                fss_reference::scalar_executor::ScalarExecutor::run::<String>,
                "Frozen graph, tensors, weights and budget",
                "Tensor output and operation counts",
                "Differential oracle",
                "Changed weights reuse the previous output digest",
                "crates/fss-reference/tests/fss_139_scalar_detector_executor_contract.rs"
            ),
        ),
        (
            "second_verifier_model_package:squeezenet11_fmpk_uncalibrated",
            linked!(
                fss_reference::ingest::package_detect::review::run_proposal_review,
                "Pinned YOLOX-Nano and SqueezeNet 1.1 plus admitted masked crop",
                "Bound classifier logits and abstention",
                "Read-only proposal review",
                "A single source becomes corroborated",
                "crates/fss-cli/tests/rc_t88_second_model_cascade.rs"
            ),
        ),
        (
            "service_lifecycle_cli:cross_platform_hardened_descriptors_and_svlc_v1_checkpoints",
            linked!(
                crate::service_cmd::execute_service,
                "Admitted service spec and target platform",
                "Rendered descriptor or checkpoint verdict",
                "Service operator",
                "A corrupt checkpoint is accepted",
                "crates/fss-cli/tests/doc_019_service_cli_e2e_contract.rs"
            ),
        ),
        (
            "site_capture_planning:exact_native_rtsp_nvr_avc_hevc_jpeg_and_protected_unifi",
            linked!(
                crate::site_plan::compile,
                "Validated source manifest with matching probe receipts",
                "Per-source command plan",
                "Capture supervisor",
                "A stale probe authorizes a changed source",
                "crates/fss-cli/tests/site_cli_contract.rs"
            ),
        ),
        (
            "site_clock_witness_admission:node_ntp_bounds_and_vendor_disagreement",
            linked!(
                fss_reference::site::clock_evidence::evaluate_site_clock_admission,
                "Bounded node and vendor observations",
                "Alignment disposition",
                "Site clock admission",
                "A discontinuity yields a precise UTC window",
                "crates/fss-reference/tests/site_clock_contract.rs"
            ),
        ),
        (
            "site_manifest_validation",
            linked!(
                fss_daemon::manifest::SiteManifest::validate,
                "Versioned daemon site manifest",
                "Admitted adapter configuration or refusal",
                "Daemon supervisor",
                "An unsupported adapter starts silently",
                "crates/fss-daemon/tests/daemon_supervisor_contract.rs"
            ),
        ),
        (
            "site_payment_zone_admission:six_surface_source_mask_floor",
            linked!(
                fss_reference::site::payment_zone::evaluate_site_payment_admission,
                "All required surface attestations and source mask",
                "Payment source verdict",
                "Source admission",
                "A missing attestation is treated as clear",
                "crates/fss-reference/tests/vit_011_payment_zone_contract.rs"
            ),
        ),
        (
            "site_probe_measurement:recorded_describe_and_rtpdump",
            linked!(
                fss_reference::site_probe::measure_probe,
                "Recorded description and matching RTP dump",
                "Measured source receipt",
                "Site planning",
                "Different stream parameters retain the previous receipt",
                "crates/fss-cli/tests/site_probe_file.rs"
            ),
        ),
        (
            "site_probe_native_rtsp_nvr:approved_avc_hevc_jpeg_teardown_ack",
            linked!(
                fss_reference::site::live_probe::LiveSiteProbe::connect,
                "Approved loopback source and finite budget",
                "Picture and teardown accounting",
                "Probe receipt reader",
                "Missing teardown acknowledgement is reported as clean",
                "crates/fss-reference/tests/site_live_probe_contract.rs"
            ),
        ),
        (
            "site_recorder_retrieval_admission:readonly_onvif_profile_g_and_vendor_export",
            linked!(
                fss_reference::site::recorder_retrieval::evaluate_site_recorder_retrieval_admission,
                "Owner-authorized read-only recorder window",
                "Admitted range and gaps",
                "Retrieval planner",
                "An unauthorized time interval is admitted",
                "crates/fss-cli/tests/vit_022_recorder_retrieval_cli_e2e_contract.rs"
            ),
        ),
        (
            "site_rights_lease_admission:ed25519_fldt_verdicts",
            linked!(
                fss_reference::site::rights_lease::evaluate_site_rights_admission,
                "Issuer, use context and current footage verdict",
                "Scoped rights decision",
                "Source admission",
                "An expired lease still admits use",
                "crates/fss-cli/tests/vit_010_rights_lease_e2e_contract.rs"
            ),
        ),
        (
            "slab_spsc_zero_alloc_frame_ring",
            fixture!(
                fss_tensor::slab_ring::SlabFramePool::new,
                "Preallocated lab slots and privacy generation",
                "Slot and recycling counts",
                "Test ring consumer",
                "A withheld frame enters the consumer queue",
                "crates/fss-cli/tests/rc_t96_slab_spsc_and_lrc_tier.rs"
            ),
        ),
        (
            "streaming_semantic_observer_drivers:live_daemon_dispatch_wired",
            linked!(
                fss_daemon::observer_supervisor::ObserverWorkerCore::try_step_nonblocking,
                "Admitted observer route, masked frame and budget",
                "Observation or withholding reason",
                "Supervisor outcome ledger",
                "A disconnected observer claims fresh coverage",
                "crates/fss-daemon/tests/rc_t18_supervisor_observer_routing_contract.rs"
            ),
        ),
        (
            "submodular_voi_lazy_greedy_planner",
            linked!(
                fss_reference::voi_submodular::select_voi_probes,
                "Bounded probe candidates and costs",
                "Advisory probe set",
                "Information gathering review",
                "Selection spends more than its grant",
                "crates/fss-cli/tests/rc_t94_submodular_voi_duality.rs"
            ),
        ),
        (
            "trained_detector_package:yolox_nano_verified_fmpk_uncalibrated",
            linked!(
                fss_reference::ingest::rgb_package::RgbDetectorPackage::load,
                "Pinned YOLOX-Nano package, license policy and graph",
                "Verified detector generation",
                "Package detector",
                "A changed package is admitted under the old digest",
                "crates/fss-cli/tests/slo_model_001_package_detect_contract.rs"
            ),
        ),
        (
            "tutk_newprotocol_live_capture:wyzecamv4_hl_cam4_lab_tuple",
            linked!(
                fss_daemon::NetworkAdapterDriver::with_tutk_enrollment,
                "Owner-enrolled adapter and exact lab tuple",
                "Tuple-specific capture state",
                "Lab capture reader",
                "Unsupported firmware inherits a prior observation",
                "crates/fss-cli/tests/tutk_capture_contract.rs"
            ),
        ),
        (
            "tuya_lan_daemon_supervision:v34_v35_vault_zeroize",
            linked!(
                fss_daemon::TuyaDaemonDriver::new,
                "Authorized library fixture for a supported LAN generation",
                "Driver state",
                "Lab supervisor",
                "Library construction is labelled installed manifest support",
                "crates/fss-daemon/tests/rc_t89_remote_tls_and_tuya.rs"
            ),
        ),
        (
            "two_sensor_corroborated_webhook_alert",
            linked!(
                fss_daemon::standing_alerts::StandingAlertEngine::evaluate_retained_and_enqueue,
                "Two independent sources and approved standing policy",
                "Admitted or suppressed intent",
                "Standing notification outbox",
                "Duplicating one camera admits dispatch",
                "crates/fss-daemon/tests/standing_alerts_disjoint_tests.rs"
            ),
        ),
        (
            "unified_camera_discovery:census_beacons_mdns_ssdp_wsdiscovery_fingerprint_dispatch",
            linked!(
                fss_reference::discovery::dispatch,
                "Retained lab device observations",
                "Tentative adapter recommendation",
                "Commissioning preview",
                "A tentative fingerprint counts as streaming",
                "crates/fss-cli/tests/discover_pure_rust_contract.rs"
            ),
        ),
        (
            "uvc_acquisition:linux_v4l2_safe_ioctl_hindsight_replay",
            linked!(
                fss_daemon::open_live_v4l2_supervision_session,
                "Owner-authorized Linux V4L2 session",
                "Negotiation result or explicit refusal",
                "Acquisition library",
                "A replay fixture is counted as physical negotiation",
                "crates/fss-reference/tests/rc_t86_v4l2_ioctl_boundary.rs"
            ),
        ),
    ] {
        push(id.to_owned(), CapabilityTier::Implemented, sym);
    }

    // Dynamic catalog-derived entries (pinned against domains.rs & graph_algorithms.json).
    push(
        format!(
            "graph_algorithms_implemented_unqualified:{implemented_graphs}_of_{registered_graphs}"
        ),
        CapabilityTier::Implemented,
        linked!(
            crate::fss_cmd::graph_inventory,
            "Current graph algorithm registry",
            "Count of unique implemented and registered algorithms",
            "Capability summary",
            "Duplicating an ID inflates the count",
            "crates/fss-cli/tests/rc_t91_main10_and_capabilities.rs"
        ),
    );
    push(
        format!("unified_fss_backends:{native}_in_process_{delegated}_delegated_{hybrid}_hybrid"),
        CapabilityTier::Implemented,
        linked!(
            crate::unified::execute_unified_with_control,
            "Compiled domain and backend assignments",
            "Native, delegated and hybrid counts",
            "CLI dispatcher",
            "A changed backend leaves the old count",
            "crates/fss-cli/tests/unified_cli_grammar_contract.rs"
        ),
    );
    push(
        format!("unified_fss_cli_grammar:{domains}_domains_{verbs}_verbs_canonical_handles"),
        CapabilityTier::Implemented,
        linked!(
            crate::unified::parse_unified_tokens,
            "Compiled domain and verb tables",
            "Domain and verb counts",
            "CLI parser",
            "A listed verb has no dispatch entry",
            "crates/fss-cli/tests/unified_cli_grammar_contract.rs"
        ),
    );

    // Partial.
    for (id, sym) in [
        (
            "camera_pose_and_localization:site_calibration_cli_from_owner_correspondences_or_loose_jpeg_frames",
            linked!(
                crate::calibration_cmd::execute_calibration,
                "Owner-provided geometry or explicit calibration images",
                "Calibration evidence",
                "Site geometry review",
                "Missing correspondences produce a certified pose",
                "crates/fss-cli/tests/site_calibration_cli_contract.rs"
            ),
        ),
        (
            "cross_camera_association:caller_supplied_ground_plane",
            linked!(
                fss_reference::ingest::cross_camera::associate,
                "Caller-supplied common ground frame",
                "Candidate pairs and alternatives",
                "Association review",
                "An ambiguous pair becomes a physical identity",
                "crates/fss-reference/tests/cross_camera_global_contract.rs"
            ),
        ),
        (
            "live_twin_handoff_and_obj_glb_bridge",
            linked!(
                fss_twin::asset_bridge::compile_obj_to_fsstwin1,
                "Bounded offline mesh with explicit coordinate frame",
                "Compiled mesh bytes only. Live calibrated handoff remains unverified.",
                "Property twin importer",
                "The importer rejects the compiled mesh or loses the changed geometry",
                "crates/fss-daemon/tests/rc_t90_live_twin_handoff.rs"
            ),
        ),
    ] {
        push(id.to_owned(), CapabilityTier::Partial, sym);
    }

    // Genuinely Not Implemented (fail-closed refusals; `h265_main10_rext` split into
    // `h265_main10_420_decode` [implemented] vs `h265_rext_422_444` [not_implemented]).
    for (id, sym) in [
        (
            "h264_interlaced_or_non_420",
            unavailable!(
                "Interlaced or non-4:2:0 AVC outside the decoder profile",
                "Unsupported decode",
                "No decoded picture",
                "A forbidden profile yields a complete frame",
                "crates/fss-codec-h264/tests/fss_124_h264_admitted_profile_subset.rs"
            ),
        ),
        (
            "h265_rext_422_444",
            unavailable!(
                "HEVC 4:2:2 or 4:4:4 requires range-extension decoding",
                "Unsupported range extension",
                "No decoded picture",
                "Unsupported chroma is labelled Main10 4:2:0",
                "crates/fss-cli/tests/rc_t91_main10_and_capabilities.rs"
            ),
        ),
        (
            "property_reconstruction",
            unavailable!(
                "No qualified reconstruction from uncalibrated site recordings",
                "No reconstruction operation",
                "No inferred site geometry",
                "A supplied mesh is reported as an inferred property",
                "crates/fss-cli/tests/rc_t91_main10_and_capabilities.rs"
            ),
        ),
        (
            "real_footage_quality_evaluation",
            unavailable!(
                "Missing held-out, rights-cleared property-day cohort",
                "Field quality withheld",
                "No quality promotion",
                "A synthetic trial upgrades field accuracy",
                "crates/fss-cli/tests/rc_t74_property_exposure.rs"
            ),
        ),
        (
            "rtp_over_udp",
            unavailable!(
                "No admitted UDP transport for live RTP",
                "No UDP capture operation",
                "No UDP recording",
                "Packet replay is counted as live UDP support",
                "crates/fss-cli/tests/rc_t91_main10_and_capabilities.rs"
            ),
        ),
    ] {
        push(id.to_owned(), CapabilityTier::NotImplemented, sym);
    }

    entries
}

/// Counts from the same dispatcher and graph registry as the compact index.
pub(super) struct CatalogCounts {
    pub domains: usize,
    pub verbs: usize,
    pub native: usize,
    pub delegated: usize,
    pub hybrid: usize,
    pub implemented: usize,
    pub registered: usize,
}

/// One source declaration. The installed caller can select a key but cannot
/// substitute their own implementation, proof, or authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityEvidence {
    entry: CapabilityWitnessEntry,
    trace: Trace,
}

impl CapabilityEvidence {
    pub(super) fn resolve(key: &str, counts: &CatalogCounts) -> Option<Self> {
        let mut seen = BTreeSet::new();
        let mut found = None;
        for (entry, trace) in declarations(
            counts.domains,
            counts.verbs,
            counts.native,
            counts.delegated,
            counts.hybrid,
            counts.implemented,
            counts.registered,
        ) {
            if entry.id.is_empty()
                || !seen.insert(entry.id.clone())
                || (entry.tier == CapabilityTier::NotImplemented) != trace.symbol.is_empty()
            {
                return None;
            }
            if entry.id == key {
                found = Some(Self { entry, trace });
            }
        }
        found
    }

    /// One complete record per invocation. Keys in the ordinary capability
    /// index are the independent handles for the remaining records.
    #[must_use]
    pub fn to_json(&self) -> String {
        use crate::json_output::{object, string};
        let tier = match self.entry.tier {
            CapabilityTier::Implemented => "implemented",
            CapabilityTier::Partial => "partial",
            CapabilityTier::NotImplemented => "not_implemented",
        };
        let trace = self.trace;
        let symbol = if trace.symbol.is_empty() {
            "null".to_owned()
        } else {
            string(trace.symbol)
        };
        object(&[
            ("schema", string("fss.capability_evidence.v1")),
            ("id", string(&self.entry.id)),
            ("tier", string(tier)),
            ("scope", string(trace.scope)),
            ("entry", symbol),
            ("requiredInput", string(trace.input)),
            ("expectedObservation", string(trace.observable)),
            ("firstConsumer", string(trace.consumer)),
            ("falsifier", string(trace.falsifier)),
            ("checkSource", string(trace.check)),
            ("buildProvenance", BuildProvenance::current().to_json()),
            ("cargoFeatures", "[]".to_owned()),
            ("validity", string("this_build_only")),
            ("evidenceStatus", string("declaration_only")),
            ("observedScopes", "[]".to_owned()),
            ("qualified", "false".to_owned()),
            ("grantsAuthority", "false".to_owned()),
        ])
    }
}

/// The first unmet prerequisite for evaluating an untrusted candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QualificationBlocker {
    /// No candidate supplied.
    NoCandidate,
    /// The build is dirty or does not identify the claimed source tree.
    SourceMismatch,
    /// Not a canonical, nonzero SHA-256 digest.
    InvalidDigest,
    /// Empty, repeated, partial or unknown feature.
    InvalidFeatureSet,
    /// Matching inputs still need a verified receipt from the release authority.
    UnverifiedReceipt,
}

/// Diagnose a candidate without performing I/O or granting release authority.
#[must_use]
pub fn qualification_blocker(
    provenance: &BuildProvenance,
    entries: &[CapabilityWitnessEntry],
    receipt: Option<&QualificationReceiptCandidate>,
) -> QualificationBlocker {
    let Some(candidate) = receipt else {
        return QualificationBlocker::NoCandidate;
    };
    if !provenance.clean_tree
        || candidate.git_tree_sha256.is_empty()
        || provenance.git_tree_sha256.as_deref() != Some(candidate.git_tree_sha256.as_str())
    {
        return QualificationBlocker::SourceMismatch;
    }
    if candidate.receipt_sha256.len() != 71
        || !candidate.receipt_sha256.starts_with("sha256:")
        || !fss_core::ContentDigest::parse(&candidate.receipt_sha256)
            .is_ok_and(|d| d.bytes() != [0; 32] && d.to_text() == candidate.receipt_sha256)
    {
        return QualificationBlocker::InvalidDigest;
    }
    let mut known = BTreeSet::new();
    let mut eligible = BTreeSet::new();
    for row in entries {
        if row.id.is_empty() || !known.insert(row.id.as_str()) {
            return QualificationBlocker::InvalidFeatureSet;
        }
        if row.tier == CapabilityTier::Implemented {
            eligible.insert(row.id.as_str());
        }
    }
    let ids = &candidate.attested_capabilities;
    if ids.is_empty()
        || ids.len() > eligible.len()
        || ids.iter().any(|id| !eligible.remove(id.as_str()))
    {
        return QualificationBlocker::InvalidFeatureSet;
    }
    QualificationBlocker::UnverifiedReceipt
}

/// Compatibility projection. The candidate API has no verified receipt channel.
/// Only a future independently verified authority input could populate this list.
#[must_use]
pub fn evaluate_qualified_capabilities(
    provenance: &BuildProvenance,
    entries: &[CapabilityWitnessEntry],
    receipt: Option<&QualificationReceiptCandidate>,
) -> Vec<String> {
    match qualification_blocker(provenance, entries, receipt) {
        QualificationBlocker::NoCandidate
        | QualificationBlocker::SourceMismatch
        | QualificationBlocker::InvalidDigest
        | QualificationBlocker::InvalidFeatureSet
        | QualificationBlocker::UnverifiedReceipt => Vec::new(),
    }
}

/// Renders deterministic, canonically lexicographically sorted `fss.capabilities.v1` JSON.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn render_capabilities_json(
    version: &str,
    domains: usize,
    verbs: usize,
    native: usize,
    delegated: usize,
    hybrid: usize,
    implemented_graphs: usize,
    registered_graphs: usize,
    provenance: &BuildProvenance,
    receipt: Option<&QualificationReceiptCandidate>,
) -> String {
    let entries = capability_witness_table(
        domains,
        verbs,
        native,
        delegated,
        hybrid,
        implemented_graphs,
        registered_graphs,
    );
    let qualified = evaluate_qualified_capabilities(provenance, &entries, receipt);
    let qualified_set: BTreeSet<&str> = qualified.iter().map(String::as_str).collect();

    let mut implemented: Vec<&str> = entries
        .iter()
        .filter(|e| e.tier == CapabilityTier::Implemented && !qualified_set.contains(e.id.as_str()))
        .map(|e| e.id.as_str())
        .collect();
    implemented.sort_unstable();

    let mut partial: Vec<&str> = entries
        .iter()
        .filter(|e| e.tier == CapabilityTier::Partial)
        .map(|e| e.id.as_str())
        .collect();
    partial.sort_unstable();

    let mut not_implemented: Vec<&str> = entries
        .iter()
        .filter(|e| e.tier == CapabilityTier::NotImplemented)
        .map(|e| e.id.as_str())
        .collect();
    not_implemented.sort_unstable();

    let status = if qualified.is_empty() {
        "reference_implementation_unqualified"
    } else {
        "partially_qualified"
    };

    let fmt_list = |items: &[&str]| -> String {
        let mut out = String::from("[");
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(item);
            out.push('"');
        }
        out.push(']');
        out
    };
    let q_refs: Vec<&str> = qualified.iter().map(String::as_str).collect();
    let provenance_json = provenance.to_json();

    format!(
        "{{\"schema\":\"fss.capabilities.v1\",\"version\":\"{version}\",\"status\":\"{status}\",\"buildProvenance\":{provenance_json},\"qualified\":{},\"implemented\":{},\"partial\":{},\"not_implemented\":{}}}",
        fmt_list(&q_refs),
        fmt_list(&implemented),
        fmt_list(&partial),
        fmt_list(&not_implemented),
    )
}
