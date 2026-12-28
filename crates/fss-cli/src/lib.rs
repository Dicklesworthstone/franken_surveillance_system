#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable, clippy::disallowed_methods))]
//! Agent-friendly CLI library for Franken Surveillance System.
//!
//! Provides total OS-native argument parsing, deterministic rejection of trailing
//! or unknown inputs with stable error and exit identities, structured diagnostic logging,
//! and command execution for FSS binaries.

// The native capture planner is also compiled as part of this library. Keep its existing
// crate-qualified JSON imports identical in both the native binary and the pure adapter.
extern crate self as fss_cli;

/// Exact-tuple adapter compatibility, expiry, drift detection, and quarantine CLI (`DOC-028`).
pub mod adapter_compat_cmd;
/// Deterministic JSON rendering of the fss-core agent contract types.
pub mod agent_json;
/// The one alert-effect core shared by `fss-event alert`, `fss plan`, and `fss commit`.
pub mod alert_effect;
/// Explicit operator access to existing local AVC/HEVC archives; not an agent operation.
pub mod archive_cmd;
/// Manual drone-assisted calibration North Star `NS-5` proof publisher and standalone verifier (`fss-x4a.5.58.5`).
pub mod calibration_cmd;
/// Mechanically witness-derived `fss capabilities --json` surface (`RC-98`, `RC-T91`, Alien A1).
pub mod capabilities_witness;
/// Pure planning through the same source used by the native RTSP capture command.
pub mod capture_plan;
/// Work claims (FSS-226): the work-claiming intent family of `fss investigate` (AOP-006).
pub mod claim_cmd;
/// Shared strict clock-query admission and native replay for retained scene timing.
pub mod clock_alignment;
/// Pure bounded anonymous multi-camera handoff query with complete alternatives.
pub mod continuity_query;
/// Native clock replay bound to complete retained package-track handoff observations.
pub mod retained_clock_handoffs;
/// Bounded selection and complete projection report for retained package-track handoffs.
pub mod retained_continuity_query;
/// The source owner's pure retained-handoff contract, shared with the query adapter.
pub use fss_reference::ingest::package_handoffs::contract as retained_handoff_contract;
/// Compact agent wire envelopes (`<= 4 KB`, `pulse <= 1.5 KB`) and `AgentResponseEnvelope` doctor wrapper (`RC-10`).
pub mod compact_envelope;
mod compact_replay;
/// Independent cold-consumer discriminator and validator for full vs compact agent wire envelopes (`RC-80`, `RC-T73`).
pub mod compact_wire_client;
/// Read-only `fss config explain <path>` surface for Plan §26.7 5-layer precedence (`RC-28`).
pub mod config_cmd;
pub mod crosswalk;
/// Checked custody observations over verified local event authority; no effect or export grant.
pub mod custody_review;
/// Interactive Elm/MVU virtual-terminal operator cockpit and loopback auth-gated masked MJPEG preview (`RC-11`).
pub mod dashboard_cockpit;
pub mod diagnostic;
/// Platform-explicit Digest credential-file and `/dev/urandom` entropy verification boundary (`VIT-007`).
pub mod digest_platform;
/// `fss plan` / `commit` / `wait` / `cancel` (AOP-007..010): the canonical effect grammar.
pub mod effect_cmd;
/// Universal `fss/1` `AgentRequestEnvelope`/`AgentResponseEnvelope` dispatch with
/// operation-registry-owned typed payload validation (FSS-242).
pub mod envelope_dispatch;
/// `fss plan --close`: the immutable execution episode of a terminal plan (AOP-007 `close`).
pub mod episode_cmd;
pub mod error;
/// Exact event-metadata source-loss scenarios with explicit caller score assumptions.
pub mod event_counterfactual;
/// Source-bound calibrated class advice over native watch and corroboration reports.
pub mod event_fusion;
/// Session-owned H0/H1 event evidence hydration through canonical AOP-005.
pub mod event_hydration_query_cmd;
/// Offline reports bound to a separately approved event disclosure (`fss export-evidence`, `RC-194`).
pub mod export_evidence_cmd;
/// `fss feedback` (AOP-013): advisory, evidence-linked proposals; never a policy mutation.
pub mod feedback_cmd;
/// Shared findings (FSS-227): the case-board intent family of `fss investigate` (AOP-006).
pub mod finding_cmd;
/// Read-only `follow` (AOP-004 `session.follow`) since an earlier committed anchor.
pub mod follow_cmd;
/// Read-only retained footage metadata under the canonical query operation.
pub mod footage_query_cmd;
pub mod fss_cmd;
/// Pure canonical JSON rendering of numerical and source-once fusion receipts.
pub mod fusion_json;
#[doc(hidden)]
#[path = "bin/fss-import-http/plan.rs"]
pub mod http_import_plan;
pub mod hydration_cmd;
/// `fss investigate` (AOP-006): durable mission-scoped investigation cases; agent-plane writes.
pub mod investigate_cmd;
/// Bounded strict JSON reading for intent files.
pub mod json_input;
/// Deterministic JSON primitives for pure bounded query adapters.
pub mod json_output;
pub mod lab_cmd;
/// Canonical bounded discovery of retained recorded-localization metadata.
pub mod localizations_query_cmd;
/// Single-parsed-AST deterministic Markdown -> HTML5 + PDF 1.4 renderer (`IMP-FMD-PUBLISH-001`, `RC-11`).
pub mod markdown_report;
/// Request-owned MCP runtime regions, cooperative cancellation, and non-truncating output bounds (FSS-177).
pub mod mcp_region;
/// Non-destructive `fss migrate` v1-to-v2 deployment upgrader command.
pub mod migrate_cmd;
/// Explicit, proof-backed plan-outcome mission contracts under AOP-007.
pub mod mission_cmd;
/// Multicall `argv[0]` dispatch registry and deterministic symlink shims for consolidated `fss`.
pub mod multicall;
/// Explicitly owned bounded local-daemon synchronization for native source clocks.
pub mod native_clock;
pub mod negative_evidence_cmd;
/// `fss notify <preview|dispatch>`: pure-Rust TLS 1.3 webhook & multi-channel relay CLI.
pub mod notify_cmd;
/// `fss observer key <import|rotate|revoke>`: zero-argv-secret semantic observer credential CLI (`ADR-0017`, `SSO-03`).
pub mod observer_cmd;
/// Pure native ONVIF handoff selection and unchanged outer capture approval.
pub mod onvif_plan;
/// Exact retained ONVIF analysis through the canonical read-only query operation.
pub mod onvif_query_cmd;
/// Protected historical ONVIF selection and separately approved native replay handoff.
pub mod onvif_replay_plan;
/// Read-only `orient` (AOP-003) and `explain` (AOP-011) over a deployment root.
pub mod orient_cmd;
/// `fss archive <seal|verify|upload|audit|restore|crypto-erase>`: AEAD pack encryption, S3 archive & erasure.
pub mod pack_archive_cmd;
/// AOP-006 bounded retained-source probes over existing owned subscriptions.
pub mod probe_cmd;
/// Protocol taint firewall, credential containment, and capability-before-projection redaction (FSS-179).
pub mod protocol_taint;
/// Canonical source-verified sampled QSR reads shared by CLI and MCP.
pub mod qsr_query_cmd;
/// Read-only AOP-005 projection of the verified event-record query engine.
pub mod query_cmd;
/// One-command site onboarding wizard generating unified `fss.site_manifest.v2` manifests.
pub mod quickstart_cmd;
pub mod recording_query_cmd;
pub mod redact;
/// Shared bounded recorder timestamp projection for archive and retained-media queries.
pub mod replay_time_json;
/// Metadata-only discovery of retained detector and zone-report handles.
pub mod report_catalog_query_cmd;
/// Explicit cancellation borrowed from an existing transport request owner.
pub mod request_control;
/// Import explicitly bound camera poses from an authored property scene.
pub mod scene_rig;
/// Capability-pre-filtered hybrid search (`fss search`) and decay-aware operational memory (`fss memory`, `RC-11`).
pub mod search_memory_cmd;
/// Read-only service specification validation, hardened unit rendering, and `SVLC` v1 checkpoint inspection (`DOC-019`).
pub mod service_cmd;
/// Exact owner-approved session authority revocation through AOP-010.
pub mod session_cancel_cmd;
/// Durable agent sessions: `session open` (AOP-001), `session handoff` (AOP-012), and
/// `session resume` (AOP-002); agent-plane writes only.
pub mod session_cmd;
pub mod session_time;
/// Read-only site manifests and exact native capture plans; no device or credential access.
pub mod site_cmd;
/// Protected historical ONVIF handoff bindings for atomic site capture planning.
pub mod site_onvif;
/// Atomic site-to-native capture planning with exact manifest and probe bindings.
pub mod site_plan;
/// Exact approval-gated native RTSP probing with receipts or session evidence.
pub mod site_probe;
/// Measure pinned recorded RTSP/RTP evidence into native site probe receipts.
pub mod site_probe_cmd;
/// Protected exact UniFi export bindings for atomic site capture planning.
pub mod site_unifi;
/// Canonical bounded retained-source metadata and historical continuity query.
pub mod sources_query_cmd;
/// `fss status --json [--root <dir>]`: read-only retained inventory (SCHEMA-STATUS-001).
pub mod status_cmd;
/// Bounded multi-camera supervisor coordinator with explicit sequential fusion (`fss-becce`).
pub mod supervisor;
pub mod token;
/// Canonical source-verified detector track reads shared by CLI and MCP.
pub mod tracks_query_cmd;
#[doc(hidden)]
pub mod unifi_discover;
/// Pure native UniFi selection, private argument composition and outer approval.
pub mod unifi_plan;
/// Cohesive unified `fss <domain> <verb>` operational grammar, flag normalizer, and ergonomics linter.
pub mod unified;
/// `fss vault <init|set|list|revoke|doctor>`: zero-plaintext encrypted secret vault CLI.
pub mod vault_cmd;

pub use crosswalk::{
    CrosswalkValidationError, OperationCrosswalkEntry, REGISTERED_EXIT_IDENTITIES,
    REGISTERED_OPERATION_CROSSWALK, REGISTERED_RESOURCE_CROSSWALK, ResourceCrosswalkEntry,
    lookup_by_cli_command, lookup_by_library_entry_point, lookup_by_mcp_tool_name,
    lookup_by_operation_id, lookup_by_operation_name, lookup_resource_by_id,
    lookup_resource_by_name, lookup_resource_by_uri_template, validate_crosswalk_entries,
};

pub use diagnostic::{emit_diagnostic, escape_json_str, render_diagnostic};
pub use envelope_dispatch::{
    DispatchAuthority, DispatchOutcome, DispatchReceipt, ERR_AGENT_PROTOCOL,
    ERR_AGENT_TRANSPORT_DIVERGED, ERR_AUTH_DENIED, ERR_BUDGET_EXHAUSTED, ERR_IDEMPOTENCY_CONFLICT,
    MAX_REQUEST_ENVELOPE_BYTES, MAX_RESPONSE_ENVELOPE_BYTES, RequestEnvelopeSpec,
    ValidatedResponseMeta, dispatch_compiled_nl_query_with_control, dispatch_envelope_json,
    dispatch_envelope_json_with_control, dispatch_envelope_json_with_visual_hydration,
    validate_response_envelope_against_registry,
};
pub use error::{
    CliError, ERR_CLI_DUPLICATE_OPTION, ERR_CLI_INVALID_UNICODE, ERR_CLI_MALFORMED_VALUE,
    ERR_CLI_MISSING_VALUE, ERR_CLI_READ_CANCELLED, ERR_CLI_RUNTIME_FAILURE,
    ERR_CLI_TRAILING_ARGUMENT, ERR_CLI_UNEXPECTED_POSITIONAL, ERR_CLI_UNKNOWN_COMMAND,
    ERR_CLI_UNKNOWN_OPTION, ERR_DOCTOR_ATTENTION_REQUIRED, ERR_DOCTOR_NOT_A_DEPLOYMENT,
    ERR_LAB_RECOVER_ACTION_UNSUPPORTED, ERR_LAB_RECOVER_CORRUPT_HISTORY,
    ERR_LAB_RECOVER_NOTHING_TO_DO, ERR_LAB_RECOVER_PLAN_MISMATCH, ERR_LAB_RECOVER_ROOT_LOCKED,
    ExitIdentity,
};
pub use follow_cmd::{
    ERR_AGENT_FOLLOW_ANCHOR_AHEAD, ERR_AGENT_FOLLOW_ANCHOR_FOREIGN,
    ERR_AGENT_FOLLOW_ANCHOR_UNKNOWN, ERR_AGENT_FOLLOW_CONTINUATION, FollowArgs, execute_follow,
};
pub use fss_cmd::{
    DoctorArgs, FssCommand, execute_fss, execute_fss_with_exit, execute_fss_with_time,
    execute_live_fss_with_control, execute_live_fss_with_exit, help_text as fss_help_text,
    parse_fss_args, parse_fss_tokens,
};
pub use hydration_cmd::{
    HydrationAction, VALID_HYDRATION_SCENARIOS, help_text as hydration_help_text,
    parse_hydration_args, parse_hydration_tokens,
};
pub use lab_cmd::{
    LabAction, LabInterpretation, RecoverJournal, RecoverRequest,
    VALID_SCENARIOS as VALID_LAB_SCENARIOS, help_text as lab_help_text, lab_recover_diagnostic,
    parse_lab_args, parse_lab_tokens,
};
pub use migrate_cmd::{MigrateArgs, execute_migrate, parse_migrate_args};
pub use negative_evidence_cmd::{
    NEGATIVE_EVIDENCE_REPORT_SCHEMA, NegativeEvidenceAction, execute_negative_evidence,
    help_text as negative_evidence_help_text, parse_negative_evidence_tokens,
};
pub use orient_cmd::{
    ERR_AGENT_CONTEXT_INCOMPLETE, ERR_AGENT_EVENT_NOT_FOUND, ExplainArgs, OrientArgs,
    execute_explain, execute_orient,
};
pub use redact::{
    is_safe_to_echo, is_sensitive_standalone_flag, redact_argument, redact_sensitive_bytes,
    redact_value_or_digest, safe_os_repr, sanitize_and_truncate,
};
pub use request_control::RequestControl;
pub use session_cmd::{
    ERR_AGENT_HANDOFF_INVALID, ERR_AGENT_HANDOFF_NOT_FOUND, ERR_AGENT_SESSION_NOT_FOUND,
    ERR_AGENT_SESSION_STALE, ERR_AGENT_SESSION_STORE_INVALID, ERR_AGENT_SESSION_STORE_LOCKED,
    SessionCommand, SessionHandoffArgs, SessionOpenArgs, SessionResumeArgs, execute_session,
};
pub use site_cmd::{
    SiteCommand, SiteRunArgs, SiteStatusArgs, SiteStopArgs, execute_site, parse_site_args,
};
pub use status_cmd::{
    ERR_STATUS_CANCELLED, ERR_STATUS_CHANGED, ERR_STATUS_CORRUPT, ERR_STATUS_OVER_BUDGET,
    ERR_STATUS_UNREADABLE, MAX_STATUS_OUTPUT_BYTES, STATUS_SCHEMA, StatusArgs, execute_status,
    execute_status_with, parse_status_args,
};
pub use token::{ArgToken, MAX_ARG_TOKEN_BYTES, is_option_shaped, tokenize_os_args};
pub use unified::{
    CanonicalIdKind, DomainSpec, FlagSpec, FlagTranslationMode, LintFinding, LintReport,
    TOP_LEVEL_HELP_SPECS, TopLevelHelpSpec, TranslatedCompanionCall, UNIFIED_DOMAINS,
    UnifiedBackend, UnifiedCommand, UnifiedParseOutcome, VerbSpec, decode_hold_id_from_storage,
    detect_subcommand_help, encode_hold_id_for_storage, execute_unified_with_control, find_domain,
    find_verb, is_routed_unified_domain, lint_unified_cli_surface, normalize_preview_json,
    parse_unified_tokens, render_domain_help, render_top_level_help, render_verb_help,
    resolve_sibling_binary, translate_companion_args, validate_canonical_id,
};
