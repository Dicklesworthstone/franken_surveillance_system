#![forbid(unsafe_code)]
//! Command specification, argument decoding, and grammar validation for the `fss` binary.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::adapter_compat_cmd::{
    AdapterCompatCommand, execute_adapter_compat, parse_adapter_compat_args,
};
use crate::calibration_cmd::{CalibrationCommand, execute_calibration, parse_calibration_args};
use crate::effect_cmd::{
    EffectCommand, parse_cancel_args, parse_commit_args, parse_plan_args, parse_wait_args,
};
use crate::error::{CliError, ExitIdentity};
use crate::event_hydration_query_cmd::EventHydrationQueryArgs;
use crate::feedback_cmd::{FeedbackArgs, parse_feedback_args};
use crate::follow_cmd::{FollowArgs, parse_follow_args};
use crate::footage_query_cmd::{
    FootageQueryArgs, execute_footage_query_with_control, parse_query_command,
};
use crate::investigate_cmd::{InvestigateArgs, parse_investigate_args};
use crate::localizations_query_cmd::{
    LocalizationsQueryArgs, execute_localizations_query_with_control,
};
use crate::migrate_cmd::{MigrateArgs, execute_migrate_with_control, parse_migrate_args};
use crate::negative_evidence_cmd::{
    NegativeEvidenceAction, execute_negative_evidence, parse_negative_evidence_tokens,
};
use crate::onvif_query_cmd::{OnvifQueryArgs, execute_onvif_query_with_control};
use crate::orient_cmd::{ExplainArgs, OrientArgs, parse_explain_args, parse_orient_args};
use crate::qsr_query_cmd::{QsrQueryArgs, execute_qsr_query_with_control};
use crate::query_cmd::QueryArgs;
use crate::recording_query_cmd::discover::{
    RecordingDiscoveryQueryArgs, execute_recording_discovery_query_with_control,
};
use crate::recording_query_cmd::replay::retained::{
    RetainedRecordingReplayQueryArgs, execute_retained_recording_replay_query_with_control,
};
use crate::recording_query_cmd::replay::{
    RecordingReplayQueryArgs, execute_recording_replay_query_with_control,
};
use crate::recording_query_cmd::set::{
    RecordingSetQueryArgs, execute_recording_set_query_with_control,
};
use crate::recording_query_cmd::utc::{
    RecordingUtcQueryArgs, execute_recording_utc_query_with_control,
};
use crate::recording_query_cmd::utc_discover::{
    RecordingUtcDiscoveryQueryArgs, execute_recording_utc_discovery_query_with_control,
};
use crate::recording_query_cmd::utc_sessions::{
    RecordingUtcSessionsQueryArgs, execute_recording_utc_sessions_query_with_control,
};
use crate::recording_query_cmd::utc_set::{
    RecordingUtcSetQueryArgs, execute_recording_utc_set_query_with_control,
};
use crate::recording_query_cmd::{RecordingQueryArgs, execute_recording_query_with_control};
use crate::report_catalog_query_cmd::{
    ReportCatalogQueryArgs, execute_report_catalog_query_with_control,
};
use crate::service_cmd::{ServiceCommand, execute_service, parse_service_args};
use crate::session_cmd::{SessionCommand, parse_handoff, parse_session_args};
use crate::site_cmd::{SiteCommand, execute_site, parse_site_args};
use crate::sources_query_cmd::{SourcesQueryArgs, execute_sources_query_with_control};
use crate::status_cmd::{StatusArgs, execute_status_with_control, parse_status_args};
use crate::token::{ArgToken, tokenize_os_args};
use crate::tracks_query_cmd::{TracksQueryArgs, execute_tracks_query_with_control};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Options for the `doctor` command.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DoctorArgs {
    /// Optional deployment root directory to inspect.
    pub root: Option<PathBuf>,
}

/// Canonical commands supported by the `fss` CLI.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FssCommand {
    /// Print help and usage information.
    Help,
    /// Print the binary version.
    Version,
    /// Report capabilities in JSON format.
    Capabilities,
    /// Report system diagnostic doctor results in JSON format.
    Doctor(DoctorArgs),
    /// Report system status in JSON format.
    Status(StatusArgs),
    /// Read-only operator site validation and exact native capture planning.
    Site(Box<SiteCommand>),
    /// Read-only service spec validation, hardened platform unit rendering, and `SVLC` v1 checkpoint verification (`DOC-019`).
    Service(Box<ServiceCommand>),
    /// Exact-tuple adapter compatibility claims, expiry, drift detection, shadow/quarantine, and rollback (`DOC-028`).
    AdapterCompat(Box<AdapterCompatCommand>),
    /// Manual drone-assisted calibration proof bundle publication and standalone verification (`NS-5`).
    Calibration(Box<CalibrationCommand>),
    /// Negative evidence ledger management.
    NegativeEvidence(Box<NegativeEvidenceAction>),
    /// Read-only AOP-003 session.orient over a deployment root: an AgentResponseEnvelope carrying the anchor-pinned SituationCapsule, listing (never executing) its affordances.
    Orient(OrientArgs),
    /// Read-only AOP-011 explain of one published event: evidence handles, knowledge states, contradictions, and what would change them.
    Explain(ExplainArgs),
    /// AOP-004 session.follow, with explicit opt-in durable delivery and acknowledgement: an AgentResponseEnvelope carrying one exact page of the MeaningfulDelta between the situation as of that anchor and the head (protected classes never coalesced; the rest through an exact continuation).
    Follow(FollowArgs),
    /// Read-only AOP-005 exact, bounded committed event-record query.
    Query(QueryArgs),
    /// Read-only AOP-005 exact, bounded retained footage metadata query.
    FootageQuery(FootageQueryArgs),
    /// Read-only AOP-005 exact retained ONVIF vendor metadata and bounded derived analysis.
    OnvifQuery(OnvifQueryArgs),
    /// Exact retained screened QSR observations with independent source-verification consent.
    QsrQuery(QsrQueryArgs),
    /// Exact native matched detector track samples with independent source-verification consent.
    TracksQuery(TracksQueryArgs),
    /// Bounded retained detector, zone and model-run discovery without source-media reads.
    ReportCatalogQuery(ReportCatalogQueryArgs),
    /// Bounded retained sensor/stream metadata and historical diagnostics, without media reads.
    SourcesQuery(SourcesQueryArgs),
    /// Retained localization recipe and receipt discovery without source or geometry replay.
    LocalizationsQuery(LocalizationsQueryArgs),
    /// Session-owned H0/H1 event hydration with durable charges and replay-protected cursors.
    EventHydrationQuery(Box<EventHydrationQueryArgs>),
    /// Read-only AOP-005 exact native AVC/HEVC recording catalog metadata.
    RecordingQuery(RecordingQueryArgs),
    /// Exact recorder UTC assertions with an explicit, bounded source-verification grant.
    RecordingReplayQuery(RecordingReplayQueryArgs),
    /// Recorder UTC from one exact completed import, without the original archive.
    RetainedRecordingReplayQuery(RetainedRecordingReplayQueryArgs),
    /// One bounded query over explicitly pinned recording catalogs in one decode clock.
    RecordingSetQuery(RecordingSetQueryArgs),
    /// Complete metadata discovery in one exact native archive namespace.
    RecordingDiscoveryQuery(RecordingDiscoveryQueryArgs),
    /// Read-only AOP-005 UTC candidates under one exact retained node-clock companion.
    RecordingUtcQuery(RecordingUtcQueryArgs),
    /// Exact UTC candidates across a bounded explicit catalog set.
    RecordingUtcSetQuery(RecordingUtcSetQueryArgs),
    /// Conditional UTC candidates from one completely discovered archive namespace.
    RecordingUtcDiscoveryQuery(RecordingUtcDiscoveryQueryArgs),
    /// One read-only UTC query across independently pinned capture sessions.
    RecordingUtcSessionsQuery(RecordingUtcSessionsQueryArgs),
    /// AOP-006 investigate: durable mission-scoped investigation cases (agent-plane cognition writes; no probe is executed and no effect authority is granted).
    Investigate(Box<InvestigateArgs>),
    /// AOP-006 existing retained-source supervision with explicit receipt/ACK and durable quotes.
    Probe(Box<crate::probe_cmd::ProbeArgs>),
    /// AOP-006 investigate, work-claiming intent family (FSS-226): bounded leases over exact case work that coordinate cognition only (never effect authority).
    Claim(Box<crate::claim_cmd::ClaimArgs>),
    /// AOP-006 investigate, shared case-board intent family (FSS-227): immutable findings with explicit disagreement, supersession, and withdrawal; conflicts are reported, never ranked away.
    Finding(Box<crate::finding_cmd::FindingArgs>),
    /// AOP-007 plan, AOP-008 commit, AOP-009 wait, AOP-010 cancel: the canonical effect grammar over the durable alert effect (plans grant nothing; preparation and commitment need the operator's exact approvals; nothing is ever resent); `plan --close` records a terminal plan's immutable execution episode.
    Effect(Box<EffectCommand>),
    /// AOP-013 feedback: an advisory, evidence-linked proposal about an existing event, case, operation, or plan (never a policy mutation).
    Feedback(Box<FeedbackArgs>),
    /// Durable mission-scoped agent sessions (agent-plane writes only; authority and effect state are never written): AOP-001 session.open opens a session and its first workspace revision at the current orient anchor, AOP-012 handoff publishes a root-last HandoffCapsule, and AOP-002 session.resume accepts a handoff and rebases it onto the head, listing every invalidated assumption.
    Session(SessionCommand),
    /// Non-destructive out-of-place v1-to-v2 deployment upgrader emitting a cryptographic equivalence receipt.
    Migrate(MigrateArgs),
    /// One-command onboarding wizard generating a validated unified `fss.site_manifest.v2` file.
    Quickstart(Box<crate::quickstart_cmd::QuickstartArgs>),
    /// Crisp structured help for a specific top-level command, nested verb, or unified domain.
    SubcommandHelp(String),
    /// Unified operational `fss <domain> <verb>` command (`camera`, `media`, `infer`, `event`,
    /// `fuse`, `graph`, `hold`, `privacy`, `backup`, `vault`, `notify`, `archive`, `observer`).
    Unified(Box<crate::unified::UnifiedCommand>),
}

impl FssCommand {
    /// Returns true if JSON envelope output is requested.
    #[must_use]
    pub fn is_json(&self) -> bool {
        match self {
            Self::Capabilities
            | Self::Doctor(_)
            | Self::Status(_)
            | Self::Service(_)
            | Self::AdapterCompat(_)
            | Self::Calibration(_)
            | Self::Orient(_)
            | Self::Explain(_)
            | Self::Follow(_)
            | Self::Query(_)
            | Self::FootageQuery(_)
            | Self::OnvifQuery(_)
            | Self::QsrQuery(_)
            | Self::TracksQuery(_)
            | Self::ReportCatalogQuery(_)
            | Self::SourcesQuery(_)
            | Self::LocalizationsQuery(_)
            | Self::EventHydrationQuery(_)
            | Self::RecordingQuery(_)
            | Self::RecordingReplayQuery(_)
            | Self::RetainedRecordingReplayQuery(_)
            | Self::RecordingSetQuery(_)
            | Self::RecordingDiscoveryQuery(_)
            | Self::RecordingUtcQuery(_)
            | Self::RecordingUtcSetQuery(_)
            | Self::RecordingUtcDiscoveryQuery(_)
            | Self::RecordingUtcSessionsQuery(_)
            | Self::Investigate(_)
            | Self::Probe(_)
            | Self::Claim(_)
            | Self::Finding(_)
            | Self::Effect(_)
            | Self::Feedback(_)
            | Self::Session(_) => true,
            Self::Site(cmd) => cmd.is_json(),
            Self::NegativeEvidence(action) => action.is_json(),
            Self::Migrate(args) => args.json,
            Self::Quickstart(args) => args.json,
            Self::Unified(cmd) => cmd.is_json(),
            Self::Help | Self::SubcommandHelp(_) | Self::Version => false,
        }
    }
}

/// Returns the static help text for `fss`.
#[must_use]
pub const fn help_text() -> &'static str {
    "Franken Surveillance System: unqualified reference implementation\n\nUSAGE:\n  fss help\n  fss version\n  fss capabilities --json\n  fss doctor --json [--root <dir>]\n      --root inspects a deployment root read-only (never writes, locks, or repairs)\n  fss status --json [--root <dir>]\n      --root reports the retained inventory read-only (anchor, sensors, streams, imports, events,\n      obligations); never device acquisition, live streaming, or real-provider alerts\n  fss site validate --manifest <file> --json\n  fss quickstart <rtsp://host[:port]/path> [--root <dir>] [--notify <https-url>] [--single-camera-alerts] [--model <file.fmpk>] [--probe] [--systemd] [--launchd] [--json]\n      one-command onboarding wizard producing a validated unified fss.site_manifest.v2 manifest, optional signed standing alert rule, and hardened service unit files\n  fss site probe --manifest <file> --source <id> --codec avc|hevc|jpeg [--media-index <n>] [--payload-type <n>] [--rtp-channel <even-n>] [--observe-frames <3..64>] [--timeout-ms <100..60000>] [--principal <id>] [--clock-ntp-peer <loopback-ip:port>] [--output receipts|session] [(--unifi-bindings <file> | --onvif-bindings <file>) --receipt-file <absolute-new-file>] [--approve <sha256>] --json\n      preview then approve native picture observation; receipt array or session evidence only after acknowledged TEARDOWN\n      optional credentials are read only after exact approval; no source recording or automatic retry\n      optional loopback NTP binds an unauthenticated node-clock interval; no clock adjustment or camera capture-time claim\n      UniFi/ONVIF AVC/HEVC uses protected bindings and a create-only private receipt file; stdout contains safe digests\n  fss site probe-file --manifest <file> --manifest-digest <sha256> --source <id> --describe-response <file> --describe-digest <sha256> --rtp-dump <file> --rtp-dump-digest <sha256> --codec avc|hevc|jpeg [--media-index <n>] [--rtp-channel <even-n>] --json\n      measure recorded AVC/HEVC/JPEG protocol bytes into a probe receipt; no camera contact, origin authentication or live freshness\n  fss site plan --manifest <file> --probes <file> [--source <id> ...] [--unifi-bindings <file>] [--onvif-bindings <file>] --archive-root <absolute-dir> --pins-root <absolute-dir> --epoch <n> --stop-after-pictures <n> [--principal <id>] --json\n      omit --source for the complete site; repeat it for an explicit subset with exact matching receipts\n      read-only operator onboarding: native AVC/HEVC/JPEG plans and exact protected UniFi/ONVIF AVC/HEVC selections\n      optional bindings read private exports/handoffs and check existing destination parents; no device contact or credential reads\n  fss site check-payment --manifest <file> --attestations <file> --now-unix-ns <u64> [--source <id> ...] --json\n      verify source-side payment-zone mask attestations across all six fixed-camera surfaces; decode masks alone never satisfy the floor\n  fss site check-rights --manifest <file> --leases <file> --keyring <file> --now-unix-ns <u64> --context <ctx> [--context <ctx> ...] [--source <id> ...] [--evidence-digest <sha256>] --json\n      verify Ed25519-signed FLDT FootageRightsProfile verdict leases across explicit non-transitive contexts; default-deny without a current signed verdict; binds policy_epoch and decision_key into evidence objects\n  fss site check-clock --manifest <file> --probes <file> [--vendor-claims <file>] [--max-uncertainty-ns <u64>] [--source <id> ...] --json\n      verify node-owned NTP clock witnesses on probe receipts and surface unverified camera/NVR clock disagreements without narrowing node UTC bounds (VIT-019)\n  fss site check-retrieval --manifest <file> --request <file> --leases <file> --keyring <file> --now-unix-ns <u64> [--attestations <file>] --json\n      verify a VIT-022 read-only recorder-of-record window retrieval request (ONVIF Profile G or vendor export) against manifest, VIT-010 signed FLDT rights leases, and VIT-011 payment-zone floor without network I/O\n  fss service <validate-spec|render-unit> --spec <file> --json\n  fss service inspect-checkpoint --checkpoint <file> --json\n      validate immutable non-root service specs, render hardened systemd/launchd/Windows/foreground/container descriptors, and verify SVLC v1 checkpoints without live host activation (DOC-019)\n  fss adapter-compat <register|migrate|evaluate|status|shadow|promote|rollback|revoke|recover|prove-ns4|verify-ns4> [--root <dir>] [--bundle-dir <dir>] --principal <id> [--capability <cap> ...] [--access-level owner|operator] [--now-unix-ns <u64>] --json\n      exact-tuple hardware/vendor compatibility claims, expiry, drift detection, shadow/quarantine lifecycle, authorized rollback, lossless v1->v2 migration, safe standards alternatives, and NS-4 proof bundle publish/verify (DOC-028, NS-4)\n  fss calibration <prove-ns5|verify-ns5> --bundle-dir <dir> [--principal <id>] [--capability <cap> ...] [--access-level owner|operator] --now-unix-ns <u64> [--valid-for-ns <u64>] [--max-work-units <u64>] [--pressure nominal|elevated|critical] [--contract-basis <sha256>] [--expected-contract-basis <sha256>] [--seed <u64>] --json\n      manual drone-assisted calibration NS-5 20-step proof matrix, root-last bundle publish, and standalone fail-closed verification; autonomous flight is outside v1 and never exposed (NS-5)\n  fss site run --manifest <site.json> [--root <deploy>] [--vault-dir <dir> --passphrase-file <0600-file>] [--once-ticks <N>] [--tick-ms <N>] [--sensor-health conservative-v1|conservative-optical-v1] [--json]\n      run the always-on Asupersync-owned fss-daemon supervising cameras, live cascade, corroboration, compaction and local IPC\n  fss site status --root <deploy> [--camera <camera-id>] [--site-id <id>] [--json]\n      query live daemon status over the local fss-ipc Unix domain socket\n  fss site stop --root <deploy> [--site-id <id>] [--json]\n      request graceful request->drain->finalize daemon shutdown over the local fss-ipc socket\n  fss query --json --root <dir> [--target events] [--event-id <id>] [--kind <kind>] [--state <state>] [--zone <zone>] [--from-ns <i128>] [--through-ns <i128>] [--max-entries <1..32>] [--anchor <token> | --at <historical-token>] [--continuation <token>] [--principal <id>]\n      read-only AOP-005 exact committed record query; an empty result never certifies physical absence\n      --anchor requires the current head; --at selects an exact historical prefix under current deletion restrictions\n  fss query --target evidence-hydration --json --root <absolute-dir> --session <id> --generation <n> --event-id <id> --revision-digest <sha256> --anchor <current-token> --level H0|H1 [--descriptor-digest <sha256>] [--budget-tokens <1..16000>] [--continuation <complete-cursor-JSON>] [--principal <id>]\n      H0 discovers the exact native metadata descriptor; H1 requires it and returns the complete canonical semantic synopsis\n      existing query/hydration session grants only; H0 costs 5000 and H1 costs 16000 cumulative session tokens\n      charge and progressive cursor state commit together in agent/ before output; continuation is full receipt.continuation JSON, never a token\n      one shared retained-metadata payload allowance, 60-second cooperative deadline, 256 KiB complete response or refusal; no source media or effects\n  fss query --target footage --json --root <dir> [--sensor <id>] [--stream <id>] [--from-ns <i128>] [--through-ns <i128>] [--max-entries <1..32>] [--anchor <token>] [--continuation <token>] [--principal <id>]\n      read-only AOP-005 completed-import capsule metadata with verified custody and exact pagination\n      time bounds overlap recorded intervals in their declared clock basis; no UTC conversion, media bytes, coverage or absence claim\n  fss query --target qsr --json --root <absolute-dir> --report-digest <sha256> --verify-qsr-source=yes [--zone-roles <inline-JSON>] [--lane-stages <inline-JSON>] [--anchor <token>] [--principal <id>] [--max-query-read-bytes <n>] [--max-query-read-objects <n>]\n      exact retained screened package-zone report; roles area|queue|register, ordered lane stages inferred from existing zones\n      complete sampled counts, presence, dwell and lane observations with explicit unknowns; immutable custody verification without model execution, recovery, writes or media disclosure\n  fss query --target localizations --json --root <absolute-dir> [--sensor <id>] [--stream <id>] [--import-id <sha256>] [--twin-digest <sha256>] [--max-entries <1..32>] [--anchor <token>] [--continuation <token>] [--principal <id>] [--max-query-read-bytes <n>] [--max-query-read-objects <n>] [--max-query-results <1..1024>]\n      AOP-005 retained localization recipe/receipt discovery: H0 metadata only; no replay or calibration adoption\n  fss query --target reports --json --root <absolute-dir> [--family package_detection_record|package_zone_report|model_invocation_receipt|observer_event] [--observer-history windowed] [--from-ns <i128>] [--through-ns <i128>] [--max-entries <1..32>] [--anchor <token>] [--continuation <token>] [--principal <id>] [--max-query-read-bytes <n>] [--max-query-read-objects <n>] [--max-query-results <1..4096>]\n      discover exact retained report, record and publication handles from the complete verified bounded metadata index\n      observer_event is explicit; --observer-history windowed verifies bounded full history while materializing one page beyond the 4096-row complete-index limit\n      native fss-infer model rows expose the stored receipt SHA and model_run.run_identity for --run-id selection; generic executor-activity receipts are outside this catalog\n      metadata only, without model, tensor or source-media reads; no source-availability, QSR-eligibility, coverage or absence claim\n  fss query --target tracks --json --root <absolute-dir> --report-digest <sha256> --label <model-label> --verify-tracks-source=yes [--confirmation-hits <n>] [--maximum-missed-frames <n>] [--minimum-iou-ppm <0..1000000>] [--max-entries <1..32>] [--anchor <token>] [--continuation <token>] [--principal <id>] [--max-query-read-bytes <n>] [--max-query-read-objects <n>]\n      source-verified native matched detector observations with exact provenance, sample confirmation state and continuity/reset boundaries\n      exact pagination under current authority; no model execution, writes, source disclosure, predicted-only samples or physical identity/absence claim\n  fss query --target onvif --json --root <dir> --analysis tracks|lifecycle|zones --sources <JSON-array> [--zone-policy <inline-JSON>] [--max-entries <1..32>] [--anchor <token>] [--principal <id>]\n      exact ordered XML/RTP source pins {kind,identity,root}; zones requires an explicit raw-coordinate policy\n      read-only redacted vendor metadata and complete source/frame/object/analysis rows or refusal; no recovery, locks, writes or original bytes\n      vendor relationships establish no physical identity, calibrated occupancy, coverage or absence; no continuation or disclosure expansion\n  fss session orient --json --root <dir> [--session <id>] [--view pulse|brief|epistemic_map] [--principal <id>] [--budget-tokens <n>]\n      (alias: fss orient) read-only AOP-003 session.orient: AgentResponseEnvelope with the SituationCapsule; lists affordances, never executes them\n      --session reads an owned durable mission/workspace at the current head without rebasing, renewing, or writing its journal\n  fss explain --json --root <dir> --event-id <id> [--principal <id>] [--view decision_diff|forensic] [--budget-tokens <n>] [--custody yes|no] [--at <historical-token>]\n      read-only AOP-011 complete event explanation; decision_diff max1800, explicit forensic default8000/max16000 tokens\n      --custody yes checks retained support availability; no view or budget is widened automatically\n      --at explains the event revision at an exact historical prefix; current deletion restrictions and byte custody still apply\n  fss explain --json --root <dir> --question what_changed --event-id <id> --from-revision-digest <sha256> --to-revision-digest <sha256> [--principal <id>] [--view decision_diff|forensic] [--budget-tokens <n>]\n      exact current revision and immediate predecessor; complete recorded metadata and field/evidence changes under immutable custody\n      no historical --at, learning, custody override or fusion combination; no source-media reads or event/effect changes\n  fss explain --json --root <dir> --question what_if --event-id <id> --counterfactual <inline-json> [--principal <id>] [--view decision_diff|forensic] [--budget-tokens <n>]\n      complete hypothetical loss of declared failure domains using an exact current revision, explicit ppm scores and verified calibration counts\n      input schema fss.event_counterfactual_request.v1; current immutable metadata custody, complete baseline/projected queries and unchanged event declaration\n      missing physical coverage remains a gap; no media hydration, event/policy mutation or effect authority; see docs/AGENT_EVENT_COUNTERFACTUALS.md\n  fss explain --json --root <dir> --session <id> --learning-root <sha256> [--view decision_diff|forensic] [--budget-tokens <n>] [--principal <id>]\n      read one exact owned learning publication and its complete verified metadata under current read authority; no original feedback request is required\n  fss session follow --json --root <dir> --since <anchor> [--view pulse|brief] [--principal <id>] [--max-entries <n>] [--continuation <token> | --wait-ms <1..10000> | --session <id> --subscription <id> [--acknowledge <sha256>]]\n      (alias: fss follow) AOP-004 session.follow: exact MeaningfulDelta pages; optional read-only bounded wait\n      --session/--subscription opts into durable adjacent-prefix delivery in agent/; explicit --acknowledge consumes only the exact retained page; ambiguous ordering requires resnapshot\n  fss query --target recordings --json --root <deployment> --archive-root <archive> --codec avc|hevc --catalog-slot <slot> --catalog-root <sha256> --sensor <id> --stream <id> --generation <n> --source-anchor <sha256> --receive-clock <sha256> --decode-clock <sha256> --time-scale <n> (--start-tick <n> --end-tick <n> | --clock-slot <slot> --clock-root <sha256> --start-utc-ns <u64> --end-utc-ns <u64>) [--max-windows <1..32>] [--max-hydration-bytes <n>] [--anchor <token>] [--principal <id>]\n      one exact native catalog; half-open decode-clock or declared node-clock UTC interval, H0 handles and whole-window hydration quote\n      UTC requires the exact retained clock companion; unannotated windows remain clock_unavailable and consume output bounds\n      no recovery or source-media reads; trusted UTC, camera exposure time, payload availability, coverage and absence remain unknown\n  fss query --target recordings --json --root <deployment> --retained-import <sha256> <same exact replay pins, NTP era and UTC interval> --verify-replay-source=yes [--max-query-read-bytes <1..4294967296>] [--max-query-read-objects <1..4000000>]\n      reconstruct recorder assertions from a completed retained import after the original archive is offline\n      one cumulative payload-byte/read-attempt balance covers history, metadata, originals and final revalidation; no archive path, recovery, locks, writes or media output\n  fss query --target recordings --json --root <deployment> --archive-root <archive> --codec avc|hevc --replay-root <sha256> --replay-request <sha256> --sensor <id> --stream <id> --generation <n> --source-anchor <sha256> --receive-clock <sha256> --decode-clock <sha256> --time-scale <n> --ntp-era <u32> --utc-start-ns <i128> --utc-end-ns <i128> --verify-replay-source=yes [--max-query-results <1..128>] [--max-query-read-bytes <1..4294967296>] [--max-query-io-calls <1..4000000>] [--anchor <token>] [--principal <id>]\n      explicit source-read grant verifies original AVC/HEVC packet closures and returns complete recorder UTC assertions\n      source work bounds: --max-query-windows <1..64>, --max-query-samples <1..16384>, --max-query-packets <1..262144>, --max-query-source-bytes <1..2147483648>\n      default 32 total matching/unknown/source-only rows, at most 128; complete fss/1 output at most 256 KiB or refusal\n      NTP era is explicit; time uncertainty covers rounding only. No trusted clock, physical absence or source-media disclosure\n  fss query --target recordings <same source pins and either decode-tick or retained-clock UTC options> (--catalogs <slot=root,...> | --discover-catalogs yes)\n      --catalogs verifies up to eight exact catalog pins using decode-clock or retained-clock UTC bounds; --discover-catalogs finds every canonical page in the selected source/clock namespace\n      discovery checks up to 4096 windows and 1024 pages; return at most 32 selected windows or refuse the whole request\n      UTC discovery retains exact clock-slot/root pins; every unannotated window remains a candidate and consumes the same bounds\n      unindexed tails, changed roots or deletion restrictions refuse; empty metadata never certifies physical absence\n  fss query --target recordings --json --root <deployment> --archive-root <archive> --sessions <JSON-array> --start-utc-ns <u64> --end-utc-ns <u64> [--max-windows <1..32>] [--max-hydration-bytes <n>] [--anchor <token>] [--principal <id>]\n      one to eight sessions of the same sensor and stream, each with its own codec, generation, source/decode scope, catalogs and clock pins\n      one aggregate read/output allowance; per-session clock provenance and unknown candidates remain explicit; no clock-equivalence or physical continuity claim\n  fss session open --json --root <dir> (--mission <text-or-file> | --mission-text <literal>) --objective <text> [--principal <id>] [--view pulse|brief|epistemic_map] [--budget-tokens <n>]\n      AOP-001 session.open: a durable mission-scoped session and its first workspace revision at the current orient anchor (writes agent/ only)\n      --mission-text is always literal text, including path-shaped values; it cannot be combined with --mission\n  fss handoff --json --root <dir> --session <id> [--principal <id>] [--note <text>]\n      (alias: fss session handoff) AOP-012 handoff: publishes a root-last HandoffCapsule sealed as of the session's anchor\n  fss session resume --json --root <dir> --handoff <id> [--principal <id>]\n      AOP-002 session.resume: accepts the handoff, lists every invalidated assumption, and rebases the session onto the head\n  fss investigate --json --root <dir> --session <id> --transition <open|inspect|list|activate|cite|assess|set-state|conclude|rebase|readmit|expand> [--principal <id>] [transition options]\n      AOP-006 investigate: ordinary case transitions maintain hypotheses, citations, dispositions and stop rules; explicit retained probe transitions follow below (writes agent/ only)\n  fss investigate --json --root <dir> --session <id> --transition <claim|claim-inspect|claim-list|claim-activate|claim-progress|claim-block|claim-complete|claim-release|claim-renew|claim-expire|claim-transfer|claim-reclaim> [--case <id> --work case|hypothesis:<id>|discriminator:<id>|probe:<id>] [--claim <id> --expected <sha256>] [claim options]\n      AOP-006 investigate (work claims): bounded leases over exact case work so collaborating sessions never duplicate it; coordination only, never effect authority\n  fss investigate --json --root <dir> --session <id> --transition <finding|finding-withdraw|finding-list> [--case <id> --claim <text> --state <knowledge-state> --supporting <sha256,...> [--contradicting ..] [--hypothesis <id>] [--follow-up <ids>] [--disagrees-with <findings>] [--supersedes <finding>]] [--finding <id>]\n      AOP-006 investigate (findings): immutable shared findings; disagreements stay visible as conflicts until a supersession or withdrawal\n  fss investigate --json --root <dir> --session <id> --transition <probe|probe-inspect|probe-ack|probe-discard|probe-advance> --subscription <id> --authority-root <sha256> [--view case|forensic] [--receipt <sha256> | --window-index <1..31> --after-receipt <sha256>] [--principal <id>]\n      AOP-006 existing retained-source probe: default case max5000, explicit forensic max16000 for complete proofs; explicit ACK and cumulative work/token charges; no new recipe or live device effect\n      linked probe additionally requires --case <id> --expected <sha256> --hypothesis <id> --side support|contradiction --subscription-state <sha256>\n      --transition probe-citation with the same case target recovers a historical link without source work; omit --subscription-state for lookup\n  fss plan --json --root <dir> --session <id> --intent alert --event-id <id> --relay <ip:port> --path <path> --plaintext-approval <sha256> --deadline-ms <n> [--disclosure-profile references-v1|event-metadata-v1] [--metadata-approval <sha256>] [--case <id>] [--approve <plan-approval>] [--principal <id>]\n      AOP-007 plan: publish a witnessed ControlPlan; with the operator's exact plan approval, durably prepare the alert\n      event-metadata-v1 separately approves declared event metadata; preview pins full request SHA-256/bytes, max4096; current health stays unknown\n  fss plan --json --root <dir> --session <id> --close <plan-id> [--principal <id>]\n      AOP-007 plan (close): once the plan's effect is terminal, record its immutable execution episode (predictions, receipts, outcome, attribution, residual uncertainty)\n  fss commit --json --root <dir> --plan <plan-id> --approve <dispatch-approval> [--principal <id>]\n      AOP-008 commit: revalidate the plan, commit durably, send exactly one webhook; a lost acknowledgement is indeterminate, never resent\n  fss commit --json --root <dir> --reconcile <delivered|not_delivered> --operation <id> --evidence <sha256> --statement <text> [--approve <reconcile-approval>] [--principal <id>]\n      AOP-008 commit (reconcile): owner-attested reconciliation of a dispatched alert; preview, then exact approval; never a resend\n  fss wait --json --root <dir> --operation <id> --deadline-ms <n> [--principal <id>]\n      AOP-009 wait: bounded read until the operation leaves its current state\n  fss cancel --json --root <dir> --operation <id> [--approve <cancel-approval>] [--principal <id>]\n      AOP-010 cancel: preview, then cancel a still-prepared operation under its exact approval\n  fss cancel --json --root <dir> --session <id> [--approve <cancel-approval>] [--principal <id>]\n      AOP-010 cancel: revoke future session authority under exact owner approval; preserve plans, claims and external obligations\n  fss feedback --json --root <dir> --session <id> --target <event|case|operation|plan>:<id> --kind <kind> --statement <text> [--supporting <sha256,...>] [--contradicting <sha256,...>] [--disposition <d>] [--principal <id>]\n      AOP-013 feedback: publish an advisory, evidence-linked proposal (never mutates policy)\n  fss migrate --from <v1-root> --to <new-v2-root> [--json] [--progress-jsonl]\n      non-destructive out-of-place v1-to-v2 deployment migration with cryptographic equivalence receipt\n  fss negative-evidence <init|list|verify|append> [--path <file>] [--json]\n\nUNIFIED OPERATIONAL DOMAINS (`fss <domain> <verb> [--help]`):\n  fss site    <validate|probe|probe-file|plan|run|status|stop>\n  fss camera  <discover|capture-rtsp|capture-tutk|capture-onvif|probe-unifi|list>\n  fss media   <import|import-rtsp|import-http|decode|verify|export>\n  fss infer   <activity|package-detect|profile>\n  fss event   <watch|read|detect-osd|corroborate|alert|delete>\n  fss fuse    <evaluate|ablate|profile|scene>\n  fss graph   <coverage|claims|failures|obligations|atlas>\n  fss hold    <list|place|release|policy>\n  fss privacy <list|set-mask|review>\n  fss backup  <plan|create|inspect|restore>\n  fss migrate --from <v1-root> --to <new-v2-root> [--json] [--progress-jsonl]\n  fss vault   <init|set|list|revoke|doctor>\n  fss notify  <preview|dispatch>\n  fss archive <seal|verify|pin-root|verify-replica|upload|audit|restore|crypto-erase>\n  fss observer key <import|rotate|revoke>\n  Uniform flags: --root <deployment-dir>, --archive <archive-dir>, --site <site-id>, --approve <sha256>, --json, and --help / -h.\n\nCompanion binaries: fss-file (import and decode recorded media), fss-infer (scalar model\nexecution, detection, tracking), fss-event (recorded event reports and publication,\nowner site calibration from correspondences),\nfss-archive (RTSP/HTTP capture archives), fss-lab (deterministic scenarios).\nNothing is release-qualified; the capabilities command lists what is implemented."
}

/// Parses OS-native arguments for `fss` with total validation and exact grammar exhaustion.
pub fn parse_fss_args<I>(args: I) -> Result<FssCommand, CliError>
where
    I: IntoIterator<Item = OsString>,
{
    let tokens = tokenize_os_args(args)?;
    parse_fss_tokens(&tokens)
}

/// Validates and parses a slice of pre-tokenized arguments.
pub fn parse_fss_tokens(tokens: &[ArgToken]) -> Result<FssCommand, CliError> {
    if tokens.is_empty() {
        return Ok(FssCommand::Help);
    }

    let first = &tokens[0];
    if let Some(subcommand_help) = crate::unified::help::detect_subcommand_help(tokens) {
        return Ok(FssCommand::SubcommandHelp(subcommand_help));
    }
    match first.as_str() {
        "help" | "--help" | "-h" => {
            if tokens.len() > 1 {
                return Err(CliError::TrailingArgument {
                    argument: tokens[1].raw.clone(),
                    index: tokens[1].index,
                    command: Some(first.raw.clone()),
                });
            }
            Ok(FssCommand::Help)
        }
        "version" | "--version" | "-V" => {
            if tokens.len() > 1 {
                return Err(CliError::TrailingArgument {
                    argument: tokens[1].raw.clone(),
                    index: tokens[1].index,
                    command: Some(first.raw.clone()),
                });
            }
            Ok(FssCommand::Version)
        }
        "capabilities" => {
            parse_json_only_subcommand("capabilities", tokens, FssCommand::Capabilities)
        }
        "doctor" => parse_doctor_tokens(tokens),
        "status" => parse_status_tokens(tokens),
        "site" => parse_site_args(tokens).map(|command| FssCommand::Site(Box::new(command))),
        "service" => {
            parse_service_args(tokens).map(|command| FssCommand::Service(Box::new(command)))
        }
        "adapter-compat" => parse_adapter_compat_args(tokens)
            .map(|command| FssCommand::AdapterCompat(Box::new(command))),
        "calibration" => {
            parse_calibration_args(tokens).map(|command| FssCommand::Calibration(Box::new(command)))
        }
        // The registered spellings (AGENT_OPERATING_MODEL.md section 24.1, the frozen public
        // registry `gen:fss1:public-v1`, and architecture/operation_crosswalk.json) are
        // `fss session orient` (AOP-003), `fss session follow` (AOP-004), and `fss handoff`
        // (AOP-012); `fss orient`, `fss follow`, and `fss session handoff` are their recorded
        // aliases and parse to the same command.
        "orient" => parse_orient_tokens(tokens),
        "explain" => parse_explain_tokens(tokens),
        "follow" => parse_follow_tokens(tokens),
        "query" => parse_query_command(tokens),
        "investigate" if crate::probe_cmd::selects_probe(tokens) => {
            crate::probe_cmd::parse_probe_args(tokens).map(|args| FssCommand::Probe(Box::new(args)))
        }
        "investigate" if crate::finding_cmd::selects_finding(tokens) => {
            crate::finding_cmd::parse_finding_args(tokens)
                .map(|args| FssCommand::Finding(Box::new(args)))
        }
        "investigate" if crate::claim_cmd::selects_claim(tokens) => {
            crate::claim_cmd::parse_claim_args(tokens).map(|args| FssCommand::Claim(Box::new(args)))
        }
        "investigate" => {
            parse_investigate_args(tokens).map(|args| FssCommand::Investigate(Box::new(args)))
        }
        "plan" if crate::mission_cmd::selects_mission(tokens) => {
            crate::mission_cmd::parse_mission_args(tokens)
                .map(|args| FssCommand::Effect(Box::new(EffectCommand::Mission(args))))
        }
        "plan" if crate::episode_cmd::selects_close(tokens) => {
            crate::episode_cmd::parse_close_args(tokens)
                .map(|args| FssCommand::Effect(Box::new(EffectCommand::Close(args))))
        }
        "plan" => parse_plan_args(tokens)
            .map(|args| FssCommand::Effect(Box::new(EffectCommand::Plan(args)))),
        "commit" => parse_commit_args(tokens).map(|command| FssCommand::Effect(Box::new(command))),
        "wait" => parse_wait_args(tokens)
            .map(|args| FssCommand::Effect(Box::new(EffectCommand::Wait(args)))),
        "cancel" if crate::session_cancel_cmd::selects_session(tokens) => {
            crate::session_cancel_cmd::parse_session_cancel_args(tokens)
                .map(|args| FssCommand::Effect(Box::new(EffectCommand::CancelSession(args))))
        }
        "cancel" => parse_cancel_args(tokens)
            .map(|args| FssCommand::Effect(Box::new(EffectCommand::Cancel(args)))),
        "feedback" => parse_feedback_args(tokens).map(|args| FssCommand::Feedback(Box::new(args))),
        "handoff" => Ok(FssCommand::Session(SessionCommand::Handoff(parse_handoff(
            tokens,
        )?))),
        "session" => match tokens.get(1).map(ArgToken::as_str) {
            Some("orient") => parse_orient_tokens(&tokens[1..]),
            Some("follow") => parse_follow_tokens(&tokens[1..]),
            _ => parse_session_tokens(tokens),
        },
        "migrate" => parse_migrate_args(tokens).map(FssCommand::Migrate),
        "quickstart" => match crate::quickstart_cmd::parse_quickstart_args_structured(tokens) {
            Ok(args) => Ok(FssCommand::Quickstart(Box::new(args))),
            Err(err) => Err(match err.exit {
                ExitIdentity::UNKNOWN_OPTION => CliError::UnknownOption {
                    option: err.option.unwrap_or_else(|| "quickstart".to_owned()),
                    command: Some("quickstart".to_owned()),
                    index: err.index,
                },
                ExitIdentity::MISSING_VALUE => CliError::MissingValue {
                    option: err.option.unwrap_or_else(|| "quickstart".to_owned()),
                    command: Some("quickstart".to_owned()),
                    expected: err.message,
                },
                ExitIdentity::DUPLICATE_OPTION => CliError::DuplicateOption {
                    option: err.option.unwrap_or_else(|| "quickstart".to_owned()),
                    command: Some("quickstart".to_owned()),
                    index: err.index,
                },
                ExitIdentity::TRAILING_ARGUMENT => CliError::TrailingArgument {
                    argument: "[trailing]".to_owned(),
                    index: err.index,
                    command: Some("quickstart".to_owned()),
                },
                ExitIdentity::UNEXPECTED_POSITIONAL => CliError::UnexpectedPositional {
                    argument: "[positional]".to_owned(),
                    index: err.index,
                    command: Some("quickstart".to_owned()),
                },
                ExitIdentity::UNKNOWN_COMMAND => CliError::UnknownCommand {
                    command: "quickstart".to_owned(),
                    context: Some(err.message),
                    index: err.index,
                },
                _ => {
                    let reason = if err.code == crate::error::ERR_CLI_MALFORMED_VALUE {
                        err.message
                    } else {
                        format!("{}: {}", err.code, err.message)
                    };
                    CliError::MalformedValue {
                        option: err.option.unwrap_or_else(|| "quickstart".to_owned()),
                        value: "[redacted]".to_owned(),
                        reason,
                        index: err.index,
                        command: Some("quickstart".to_owned()),
                    }
                }
            }),
        },
        "negative-evidence" | "neg" | "negative" => {
            let action = parse_negative_evidence_tokens(&tokens[1..])?;
            Ok(FssCommand::NegativeEvidence(Box::new(action)))
        }
        domain if crate::unified::domains::is_routed_unified_domain(domain) => {
            match crate::unified::parse_unified_tokens(tokens)? {
                crate::unified::UnifiedParseOutcome::Help(text) => {
                    Ok(FssCommand::SubcommandHelp(text))
                }
                crate::unified::UnifiedParseOutcome::Command(cmd) => {
                    Ok(FssCommand::Unified(Box::new(cmd)))
                }
            }
        }
        unknown => {
            if unknown.starts_with('-') {
                Err(CliError::UnknownOption {
                    option: unknown.to_owned(),
                    command: None,
                    index: first.index,
                })
            } else {
                Err(CliError::UnknownCommand {
                    command: unknown.to_owned(),
                    context: None,
                    index: first.index,
                })
            }
        }
    }
}

/// Parses the `doctor` subcommand supporting `--json` and optional `--root <dir>`.
fn parse_doctor_tokens(tokens: &[ArgToken]) -> Result<FssCommand, CliError> {
    if tokens.len() == 1 {
        return Err(CliError::MissingValue {
            option: "--json".to_owned(),
            command: Some("doctor".to_owned()),
            expected: "flag `--json` is required for this command".to_owned(),
        });
    }

    let mut seen_json = false;
    let mut root: Option<PathBuf> = None;
    let mut idx = 1;

    while idx < tokens.len() {
        let arg = &tokens[idx];
        match arg.as_str() {
            "--json" => {
                if seen_json {
                    return Err(CliError::DuplicateOption {
                        option: "--json".to_owned(),
                        command: Some("doctor".to_owned()),
                        index: arg.index,
                    });
                }
                seen_json = true;
                idx += 1;
            }
            "--root" => {
                if root.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: "--root".to_owned(),
                        command: Some("doctor".to_owned()),
                        index: arg.index,
                    });
                }
                idx += 1;
                if idx >= tokens.len() {
                    return Err(CliError::MissingValue {
                        option: "--root".to_owned(),
                        command: Some("doctor".to_owned()),
                        expected: "directory path for `--root`".to_owned(),
                    });
                }
                root = Some(PathBuf::from(tokens[idx].raw.clone()));
                idx += 1;
            }
            s if s.starts_with("--root=") => {
                if root.is_some() {
                    return Err(CliError::DuplicateOption {
                        option: "--root".to_owned(),
                        command: Some("doctor".to_owned()),
                        index: arg.index,
                    });
                }
                let val = &s["--root=".len()..];
                if val.is_empty() {
                    return Err(CliError::MissingValue {
                        option: "--root".to_owned(),
                        command: Some("doctor".to_owned()),
                        expected: "directory path for `--root`".to_owned(),
                    });
                }
                root = Some(PathBuf::from(val));
                idx += 1;
            }
            opt if opt.starts_with('-') => {
                return Err(CliError::UnknownOption {
                    option: opt.to_owned(),
                    command: Some("doctor".to_owned()),
                    index: arg.index,
                });
            }
            trailing => {
                return Err(CliError::TrailingArgument {
                    argument: trailing.to_owned(),
                    index: arg.index,
                    command: Some("doctor".to_owned()),
                });
            }
        }
    }

    if !seen_json {
        return Err(CliError::MissingValue {
            option: "--json".to_owned(),
            command: Some("doctor".to_owned()),
            expected: "flag `--json` is required for this command".to_owned(),
        });
    }

    Ok(FssCommand::Doctor(DoctorArgs { root }))
}

/// Parses the `status` subcommand: `--json`, optional `--root <dir>`, and optional
/// `--max-journal-bytes <n>` (which needs `--root`), each at most once.
fn parse_status_tokens(tokens: &[ArgToken]) -> Result<FssCommand, CliError> {
    Ok(FssCommand::Status(parse_status_args(tokens)?))
}

/// Parses the `orient` subcommand: `--json`, `--root <dir>`, optional `--view`, `--principal`,
/// and `--budget-tokens`, each at most once, in either `--name value` or `--name=value` form.
fn parse_orient_tokens(tokens: &[ArgToken]) -> Result<FssCommand, CliError> {
    Ok(FssCommand::Orient(parse_orient_args(tokens)?))
}

/// Parses `explain`: required `--json`, `--root` and `--event-id`, plus optional
/// `--principal`, `--view`, `--budget-tokens` and `--custody`, each at most once.
fn parse_explain_tokens(tokens: &[ArgToken]) -> Result<FssCommand, CliError> {
    Ok(FssCommand::Explain(parse_explain_args(tokens)?))
}

/// Parses the `follow` subcommand: `--json`, `--root <dir>`, `--since <anchor>`, and optional
/// `--view`, `--principal`, `--max-entries`, and `--continuation` or `--wait-ms`, each at most once.
fn parse_follow_tokens(tokens: &[ArgToken]) -> Result<FssCommand, CliError> {
    Ok(FssCommand::Follow(parse_follow_args(tokens)?))
}

/// Parses the `session` subcommands: `open`, `handoff`, and `resume`, each with `--json`,
/// `--root <dir>`, and its own options, each at most once.
fn parse_session_tokens(tokens: &[ArgToken]) -> Result<FssCommand, CliError> {
    Ok(FssCommand::Session(parse_session_args(tokens)?))
}

/// Parses subcommands whose only permitted option is `--json` with exact exhaustion.
fn parse_json_only_subcommand(
    cmd_name: &str,
    tokens: &[ArgToken],
    command: FssCommand,
) -> Result<FssCommand, CliError> {
    if tokens.len() == 1 {
        return Err(CliError::MissingValue {
            option: "--json".to_owned(),
            command: Some(cmd_name.to_owned()),
            expected: "flag `--json` is required for this command".to_owned(),
        });
    }

    let mut seen_json = false;
    for token in &tokens[1..] {
        match token.as_str() {
            "--json" => {
                if seen_json {
                    return Err(CliError::DuplicateOption {
                        option: "--json".to_owned(),
                        command: Some(cmd_name.to_owned()),
                        index: token.index,
                    });
                }
                seen_json = true;
            }
            opt if opt.starts_with('-') => {
                return Err(CliError::UnknownOption {
                    option: opt.to_owned(),
                    command: Some(cmd_name.to_owned()),
                    index: token.index,
                });
            }
            trailing => {
                return Err(CliError::TrailingArgument {
                    argument: trailing.to_owned(),
                    index: token.index,
                    command: Some(cmd_name.to_owned()),
                });
            }
        }
    }

    if !seen_json {
        return Err(CliError::MissingValue {
            option: "--json".to_owned(),
            command: Some(cmd_name.to_owned()),
            expected: "flag `--json` is required for this command".to_owned(),
        });
    }

    Ok(command)
}

/// Executes a validated `FssCommand` and returns its standard output text.
#[must_use]
pub fn execute_fss(command: FssCommand) -> String {
    execute_fss_with_exit(command).0
}

/// Executes a validated `FssCommand` and returns output text along with exit identity.
#[must_use]
pub fn execute_fss_with_exit(command: FssCommand) -> (String, ExitIdentity) {
    execute_fss_with_clock(command, None)
}

/// Execute a local live command with a fresh transport-owned host clock capability.
#[must_use]
pub fn execute_live_fss_with_exit(command: FssCommand) -> (String, ExitIdentity) {
    let clock = crate::session_time::HostSessionTime::default();
    execute_fss_with_time(command, &clock)
}

/// Execute under a borrowed probe of the transport's existing request cancellation.
///
/// `None` means the command was cancelled before dispatch and never started. Once dispatched,
/// native execution always returns its real outcome, including durable effect receipts. The
/// transport must join that execution and preserve its actual outcome. A cancellation request
/// cannot turn completed native state or an effect receipt into a claim that no work occurred.
/// Source readers, follow waits, effect observation waits, and session admission consult the
/// same probe at their existing checkpoints. Started effect mutations retain their own native
/// owner and clock: cancelling a transport request never cancels or retries an effect.
#[must_use]
pub fn execute_live_fss_with_control(
    command: FssCommand,
    control: &crate::RequestControl<'_>,
) -> Option<(String, ExitIdentity)> {
    if control.is_cancelled() {
        return None;
    }
    let clock = crate::session_time::HostSessionTime::default();
    Some(execute_fss_with_clock_and_control(
        command,
        Some(&clock),
        control,
    ))
}

/// Execute using an explicit runtime clock; no request field supplies current time.
#[must_use]
pub fn execute_fss_with_time(
    command: FssCommand,
    clock: &dyn fss_reference::deployment_session::SessionTimeAuthority,
) -> (String, ExitIdentity) {
    execute_fss_with_clock(command, Some(clock))
}

fn execute_fss_with_clock(
    command: FssCommand,
    clock: crate::session_time::Clock<'_>,
) -> (String, ExitIdentity) {
    execute_fss_with_clock_and_control(command, clock, &crate::RequestControl::uncancelled())
}

fn execute_fss_with_clock_and_control(
    command: FssCommand,
    effect_clock: crate::session_time::Clock<'_>,
    control: &crate::RequestControl<'_>,
) -> (String, ExitIdentity) {
    let controlled_clock =
        effect_clock.map(|clock| crate::session_time::ControlledSessionTime { clock, control });
    let clock = controlled_clock
        .as_ref()
        .map(|clock| clock as &dyn fss_reference::deployment_session::SessionTimeAuthority);
    match command {
        FssCommand::Help => (help_text().to_owned(), ExitIdentity::SUCCESS),
        FssCommand::Version => (format!("fss {VERSION}"), ExitIdentity::SUCCESS),
        FssCommand::Capabilities => (
            format!(
                "{{\"schema\":\"fss.capabilities.v1\",\"version\":\"{VERSION}\",\"status\":\"reference_implementation_unqualified\",\"qualified\":[],\"implemented\":[\"file_import_custody:annexb,hevc,mjpeg,rtpplay\",\"jpeg_baseline_and_progressive_decode\",\"h264_baseline_main_high_decode\",\"h265_main_profile_decode_library:tiles_supported\",\"h265_ingest_wiring\",\"model_free_watch_pipeline\",\"detector_cascade:watch_corroborate_gate_selected_frames\",\"package_detection_event_publication\",\"h264_h265_chroma_rgb:bt709_hd_bt601_sd\",\"event_evaluation_harness\",\"calibrated_evidence_fusion:milliban_llr_common_cause_hulls_wilson_calibration\",\"two_sensor_corroborated_webhook_alert\",\"pure_rust_tls13_webhook_and_relay_alerts:rfc8446_hmac_ntfy_pushover_smtps\",\"rtp_h264_h265_depacketize\",\"rtsp_interleaved_tcp_capture\",\"onvif_soap_and_pullpoint\",\"http_mjpeg_capture\",\"fmp4_remux_avc_hevc\",\"local_capture_archive_verify_export\",\"cloud_archive:chacha20_poly1305_aead_packfile_s3_sigv4_multipart_restore\",\"mvcc_projection_store_and_chunked_packfiles\",\"asupersync_runtime_crate:unqualified\",\"daemon_supervisor_and_ipc:sync_loop_unqualified\",\"scalar_model_execution_safetensors\",\"foreground_and_learned_detection_reference\",\"kalman_iou_tracking_reference\",\"recorded_event_publication\",\"durable_ledger_root_last_publication\",\"deployment_doctor\",\"negative_evidence_ledger\",\"agent_orient_explain_follow_cli\",\"agent_follow_durable_local:explicit_ack_adjacent_journal_prefixes\",\"agent_query_cli_mcp:bounded_committed_event_records\",\"agent_tracks_query_cli_mcp:source_verified_matched_observations\",\"agent_report_catalog_cli_mcp:retained_detector_zone_metadata\",\"agent_report_catalog_cli_mcp:native_model_invocation_metadata\",\"agent_event_hydration_cli_mcp:durable_exact_h0_h3_redacted_visual\",\"agent_session_cli:open_handoff_resume\",\"agent_operations_cli:all_14_registered_fss1_operations\",\"mcp_reference_stdio:all_14_registered_fss1_operations_and_doctor\",\"agent_session_mcp:open_handoff_resume\",\"unified_fss_cli_grammar:14_domains_65_verbs_canonical_handles\",\"live_operator_view:fss_dashboard_live_uds_sse_tui_mvcc_fallback\",\"local_encrypted_secret_vault:argon2id_chacha20_zeroize\",\"privacy_masking:retained_live_and_replay_decode_owner_rectangles\",\"privacy_raw_export_refusal:file_extract_and_rtsp_archive_export\",\"coverage_single_points:alg_bridge_001_implemented_unqualified\",\"graph_algorithms_implemented_unqualified:36_of_36\",\"trained_detector_package:yolox_nano_verified_fmpk_uncalibrated\",\"site_manifest_validation\",\"site_probe_native_rtsp_nvr:approved_avc_hevc_jpeg_teardown_ack\",\"site_probe_measurement:recorded_describe_and_rtpdump\",\"site_capture_planning:exact_native_rtsp_nvr_avc_hevc_jpeg_and_protected_unifi\",\"site_payment_zone_admission:six_surface_source_mask_floor\",\"site_rights_lease_admission:ed25519_fldt_verdicts\",\"site_clock_witness_admission:node_ntp_bounds_and_vendor_disagreement\",\"site_recorder_retrieval_admission:readonly_onvif_profile_g_and_vendor_export\",\"service_lifecycle_cli:cross_platform_hardened_descriptors_and_svlc_v1_checkpoints\",\"tutk_newprotocol_live_capture:wyzecamv4_hl_cam4_lab_tuple\",\"unified_camera_discovery:census_beacons_mdns_ssdp_wsdiscovery_fingerprint_dispatch\",\"quickstart_v2_layout_onboarding_and_standing_alerts\"],\"partial\":[\"cross_camera_association:caller_supplied_ground_plane\",\"camera_pose_and_localization:site_calibration_cli_from_owner_correspondences_or_loose_jpeg_frames\",\"os_keychain_secret_vault:library_implemented_unwired\",\"daemon_asupersync_regions:library_implemented_unwired\",\"streaming_semantic_observer_drivers:implemented_factory_unwired\"],\"not_implemented\":[\"h265_main10_rext\",\"h264_interlaced_or_non_420\",\"rtp_over_udp\",\"uvc_acquisition\",\"real_footage_quality_evaluation\",\"agent_protocol_transport\",\"mcp_remote_authenticated_transport\",\"property_reconstruction\"]}}"
            ),
            ExitIdentity::SUCCESS,
        ),
        FssCommand::Doctor(DoctorArgs { root: None }) => (
            format!(
                "{{\"schema\":\"fss.doctor.v1\",\"version\":\"{VERSION}\",\"verdict\":\"no_deployment_root\",\"checks\":[{{\"id\":\"core.contracts\",\"status\":\"present\"}},{{\"id\":\"runtime.acquisition\",\"status\":\"implemented_unqualified\"}},{{\"id\":\"release.qualification\",\"status\":\"not_qualified\"}}]}}"
            ),
            ExitIdentity::SUCCESS,
        ),
        FssCommand::Doctor(DoctorArgs {
            root: Some(ref root),
        }) => {
            let Some(report) = fss_reference::doctor::inspect_deployment_cancellable(root, &|| {
                control.is_cancelled()
            }) else {
                return crate::request_control::cancelled_read("doctor", root);
            };
            let exit_id = match report.verdict {
                fss_reference::doctor::DoctorVerdict::Healthy => ExitIdentity::SUCCESS,
                fss_reference::doctor::DoctorVerdict::AttentionRequired => {
                    ExitIdentity::DOCTOR_ATTENTION_REQUIRED
                }
                fss_reference::doctor::DoctorVerdict::NotADeployment => {
                    ExitIdentity::DOCTOR_NOT_A_DEPLOYMENT
                }
                fss_reference::doctor::DoctorVerdict::Unreadable => ExitIdentity::RUNTIME_FAILURE,
            };
            let output = report.to_json();
            if control.is_cancelled() {
                return crate::request_control::cancelled_read("doctor", root);
            }
            (output, exit_id)
        }
        FssCommand::Status(ref args) => execute_status_with_control(args, control),
        FssCommand::Site(ref command) => execute_site(command),
        FssCommand::Service(ref command) => execute_service(command),
        FssCommand::AdapterCompat(ref command) => execute_adapter_compat(command),
        FssCommand::Calibration(ref command) => execute_calibration(command),
        FssCommand::NegativeEvidence(ref action) => execute_negative_evidence(action),
        FssCommand::Orient(ref args) => {
            crate::orient_cmd::execute_orient_with_control(args, clock, control)
        }
        FssCommand::Explain(ref args) => {
            crate::orient_cmd::execute_explain_with_control(args, clock, control)
        }
        FssCommand::Follow(ref args) => {
            crate::follow_cmd::execute_follow_with_request_control(args, clock, control)
        }
        FssCommand::Query(ref args) => crate::query_cmd::execute_query_with_control(args, control),
        FssCommand::FootageQuery(ref args) => execute_footage_query_with_control(args, control),
        FssCommand::OnvifQuery(ref args) => execute_onvif_query_with_control(args, control),
        FssCommand::QsrQuery(ref args) => execute_qsr_query_with_control(args, control),
        FssCommand::TracksQuery(ref args) => execute_tracks_query_with_control(args, control),
        FssCommand::ReportCatalogQuery(ref args) => {
            execute_report_catalog_query_with_control(args, control)
        }
        FssCommand::SourcesQuery(ref args) => execute_sources_query_with_control(args, control),
        FssCommand::LocalizationsQuery(ref args) => {
            execute_localizations_query_with_control(args, control)
        }
        FssCommand::EventHydrationQuery(ref args) => {
            crate::event_hydration_query_cmd::execute_event_hydration_query_with_control(
                args, clock, control,
            )
        }
        FssCommand::RecordingQuery(ref args) => execute_recording_query_with_control(args, control),
        FssCommand::RecordingReplayQuery(ref args) => {
            execute_recording_replay_query_with_control(args, control)
        }
        FssCommand::RetainedRecordingReplayQuery(ref args) => {
            execute_retained_recording_replay_query_with_control(args, control)
        }
        FssCommand::RecordingSetQuery(ref args) => {
            execute_recording_set_query_with_control(args, control)
        }
        FssCommand::RecordingDiscoveryQuery(ref args) => {
            execute_recording_discovery_query_with_control(args, control)
        }
        FssCommand::RecordingUtcQuery(ref args) => {
            execute_recording_utc_query_with_control(args, control)
        }
        FssCommand::RecordingUtcSetQuery(ref args) => {
            execute_recording_utc_set_query_with_control(args, control)
        }
        FssCommand::RecordingUtcDiscoveryQuery(ref args) => {
            execute_recording_utc_discovery_query_with_control(args, control)
        }
        FssCommand::RecordingUtcSessionsQuery(ref args) => {
            execute_recording_utc_sessions_query_with_control(args, control)
        }
        FssCommand::Investigate(ref args) => {
            crate::investigate_cmd::execute_investigate_with_time(args, clock)
        }
        FssCommand::Probe(ref args) => crate::probe_cmd::execute_probe_with_time(args, clock),
        FssCommand::Claim(ref args) => crate::claim_cmd::execute_claim_with_time(args, clock),
        FssCommand::Finding(ref args) => crate::finding_cmd::execute_finding_with_time(args, clock),
        FssCommand::Effect(ref command) => {
            crate::effect_cmd::execute_effect_with_control(command, effect_clock, control)
        }
        FssCommand::Feedback(ref args) => {
            crate::feedback_cmd::execute_feedback_with_time(args, clock)
        }
        FssCommand::Session(ref command) => {
            crate::session_cmd::execute_session_with_time(command, clock)
        }
        FssCommand::Migrate(ref args) => execute_migrate_with_control(args, control),
        FssCommand::Quickstart(ref args) => crate::quickstart_cmd::execute_quickstart(args),
        FssCommand::SubcommandHelp(text) => (text, ExitIdentity::SUCCESS),
        FssCommand::Unified(ref cmd) => crate::unified::execute_unified_with_control(cmd, control),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_commands_parse_successfully() {
        assert_eq!(parse_fss_args([]).ok(), Some(FssCommand::Help));
        assert_eq!(
            parse_fss_args([OsString::from("help")]).ok(),
            Some(FssCommand::Help)
        );
        assert_eq!(
            parse_fss_args([OsString::from("--help")]).ok(),
            Some(FssCommand::Help)
        );
        assert_eq!(
            parse_fss_args([OsString::from("version")]).ok(),
            Some(FssCommand::Version)
        );
        assert_eq!(
            parse_fss_args([OsString::from("capabilities"), OsString::from("--json")]).ok(),
            Some(FssCommand::Capabilities)
        );
        assert_eq!(
            parse_fss_args([OsString::from("doctor"), OsString::from("--json")]).ok(),
            Some(FssCommand::Doctor(DoctorArgs { root: None }))
        );
        assert_eq!(
            parse_fss_args([
                OsString::from("doctor"),
                OsString::from("--json"),
                OsString::from("--root"),
                OsString::from("/deploy/root"),
            ])
            .ok(),
            Some(FssCommand::Doctor(DoctorArgs {
                root: Some(PathBuf::from("/deploy/root")),
            }))
        );
        assert_eq!(
            parse_fss_args([OsString::from("status"), OsString::from("--json")]).ok(),
            Some(FssCommand::Status(StatusArgs::default()))
        );
    }

    #[test]
    fn trailing_arguments_are_rejected() {
        let cases = [
            vec!["help", "extra"],
            vec!["version", "extra"],
            vec!["capabilities", "--json", "extra"],
            vec!["doctor", "--json", "extra"],
            vec!["status", "--json", "extra"],
            vec!["orient", "--json", "--root", "/deploy", "extra"],
            vec![
                "explain",
                "--json",
                "--root",
                "/deploy",
                "--event-id",
                "event:x",
                "extra",
            ],
            vec![
                "follow",
                "--json",
                "--root",
                "/deploy",
                "--since",
                FOLLOW_ANCHOR,
                "extra",
            ],
            vec![
                "session",
                "resume",
                "--json",
                "--root",
                "/deploy",
                "--handoff",
                "handoff:x",
                "extra",
            ],
        ];
        for case in cases {
            let args: Vec<OsString> = case.into_iter().map(OsString::from).collect();
            let result = parse_fss_args(args);
            assert!(result.is_err());
            if let Err(err) = result {
                assert_eq!(
                    err.error_id(),
                    crate::error::ERR_CLI_TRAILING_ARGUMENT,
                    "case failed: {err:?}"
                );
            }
        }
    }

    #[test]
    fn missing_json_flag_is_rejected() {
        for cmd in [
            "capabilities",
            "doctor",
            "status",
            "orient",
            "explain",
            "follow",
        ] {
            let result = parse_fss_args([OsString::from(cmd)]);
            assert!(result.is_err());
            if let Err(err) = result {
                assert_eq!(err.error_id(), crate::error::ERR_CLI_MISSING_VALUE);
            }
        }
    }

    #[test]
    fn orient_and_explain_parse_with_defaults_and_both_value_forms() {
        let parse = |args: &[&str]| parse_fss_args(args.iter().map(OsString::from));
        let Ok(FssCommand::Orient(orient)) = parse(&["orient", "--json", "--root", "/deploy"])
        else {
            unreachable!("orient with --json and --root parses");
        };
        assert_eq!(orient.root, PathBuf::from("/deploy"));
        assert_eq!(orient.view, fss_core::AgentView::Brief);
        assert_eq!(orient.principal.as_str(), "principal:local-operator");
        assert_eq!(orient.budget_tokens, None);
        assert!(orient.session.is_none());
        let Ok(FssCommand::Orient(pulse)) = parse(&[
            "orient",
            "--root=/deploy",
            "--session=session:existing",
            "--view=pulse",
            "--budget-tokens",
            "300",
            "--principal",
            "principal:agent-7",
            "--json",
        ]) else {
            unreachable!("orient with every option parses");
        };
        assert_eq!(pulse.view, fss_core::AgentView::Pulse);
        assert_eq!(
            pulse.session.as_ref().map(|id| id.as_str()),
            Some("session:existing")
        );
        assert_eq!(pulse.budget_tokens, Some(300));
        assert_eq!(pulse.principal.as_str(), "principal:agent-7");
        assert!(
            parse(&[
                "orient",
                "--json",
                "--root",
                "/d",
                "--view",
                "pulse",
                "--budget-tokens",
                "301"
            ])
            .is_err()
        );
        let Ok(FssCommand::Explain(explain)) = parse(&[
            "explain",
            "--json",
            "--root",
            "/deploy",
            "--event-id",
            "event:watch:1",
        ]) else {
            unreachable!("explain with --event-id parses");
        };
        assert!(
            matches!(&explain.target, crate::orient_cmd::ExplainTarget::Event(id) if id.as_str() == "event:watch:1")
        );
        assert!(explain.at.is_none());
        assert!(FssCommand::Explain(explain).is_json());
        assert!(parse(&["explain", "--json", "--root", "/deploy"]).is_err());
        let Ok(FssCommand::Explain(historical)) = parse(&[
            "explain",
            "--json",
            "--root",
            "/deploy",
            "--event-id",
            "event:watch:1",
            "--at",
            FOLLOW_ANCHOR,
        ]) else {
            unreachable!("explain with exact historical anchor parses");
        };
        assert_eq!(
            historical.at.as_ref().map(|at| at.as_str()),
            Some(FOLLOW_ANCHOR)
        );
        assert!(
            parse(&[
                "explain",
                "--json",
                "--root",
                "/deploy",
                "--event-id",
                "event:watch:1",
                "--at",
                "latest",
            ])
            .is_err()
        );
    }

    /// A syntactically canonical anchor token (it resolves against no deployment).
    const FOLLOW_ANCHOR: &str = "anchor:0123456789abcdef:3:e2:\
        abababababababababababababababababababababababababababababababab";

    #[test]
    fn follow_parses_with_defaults_and_refuses_malformed_tokens() {
        let parse = |args: &[&str]| parse_fss_args(args.iter().map(OsString::from));
        let Ok(FssCommand::Follow(follow)) = parse(&[
            "follow",
            "--json",
            "--root",
            "/deploy",
            "--since",
            FOLLOW_ANCHOR,
        ]) else {
            unreachable!("follow with --json, --root, and --since parses");
        };
        assert_eq!(follow.root, PathBuf::from("/deploy"));
        assert_eq!(follow.since.as_str(), FOLLOW_ANCHOR);
        assert_eq!(follow.view, fss_core::AgentView::Pulse);
        assert_eq!(follow.principal.as_str(), "principal:local-operator");
        assert_eq!(follow.max_entries, 64);
        assert_eq!(follow.continuation, None);
        assert!(FssCommand::Follow(follow).is_json());
        let since = format!("--since={FOLLOW_ANCHOR}");
        let Ok(FssCommand::Follow(paged)) = parse(&[
            "follow",
            "--root=/deploy",
            &since,
            "--view=brief",
            "--max-entries",
            "2",
            "--continuation",
            "continuation:sha256:00ff",
            "--principal",
            "principal:agent-7",
            "--json",
        ]) else {
            unreachable!("follow with every option parses");
        };
        assert_eq!(paged.view, fss_core::AgentView::Brief);
        assert_eq!(paged.max_entries, 2);
        assert_eq!(
            paged.continuation.as_deref(),
            Some("continuation:sha256:00ff")
        );
        let refused = |extra: &[&str]| {
            let mut args = vec!["follow", "--json", "--root", "/deploy"];
            args.extend_from_slice(extra);
            parse(&args).err().map(|error| error.error_id())
        };
        let malformed = Some(crate::error::ERR_CLI_MALFORMED_VALUE);
        assert_eq!(refused(&[]), Some(crate::error::ERR_CLI_MISSING_VALUE));
        for bad in [
            "anchor:0123456789abcdef:03:e2:abab",
            "anchor:0123456789ABCDEF:3:e2:\
             abababababababababababababababababababababababababababababababab",
            "commit:3",
        ] {
            assert_eq!(refused(&["--since", bad]), malformed, "{bad}");
        }
        for extra in [
            ["--view", "epistemic_map"],
            ["--max-entries", "0"],
            ["--max-entries", "4097"],
            ["--continuation", "cursor:1"],
            ["--continuation", "continuation:UPPER"],
        ] {
            let mut args = vec!["--since", FOLLOW_ANCHOR];
            args.extend_from_slice(&extra);
            assert_eq!(refused(&args), malformed, "{extra:?}");
        }
    }

    #[test]
    fn registered_crosswalk_spellings_parse_to_their_operations() {
        // Every implemented continuity and read operation parses under the exact cli_command of
        // its crosswalk row (the frozen public registry spelling), and each recorded alias
        // parses to the identical command.
        let parse = |args: &[&str]| parse_fss_args(args.iter().map(OsString::from)).ok();
        let registered = |operation: &str| {
            crate::crosswalk::lookup_by_operation_id(operation)
                .map(|entry| entry.cli_command.split_whitespace().skip(1).collect())
                .unwrap_or_default()
        };
        let orient_tail = ["--json", "--root", "/deploy", "--view", "pulse"];
        let follow_tail = ["--json", "--root", "/deploy", "--since", FOLLOW_ANCHOR];
        let handoff_tail = ["--json", "--root", "/deploy", "--session", "session:abc"];
        let resume_tail = ["--json", "--root", "/deploy", "--handoff", "handoff:abc"];
        let open_tail = [
            "--json",
            "--root",
            "/deploy",
            "--mission",
            "m",
            "--objective",
            "o",
        ];
        let cases: [(&str, &[&str], Vec<&str>); 5] = [
            ("AOP-003", &orient_tail, vec!["orient"]),
            ("AOP-004", &follow_tail, vec!["follow"]),
            ("AOP-012", &handoff_tail, vec!["session", "handoff"]),
            ("AOP-001", &open_tail, vec!["session", "open"]),
            ("AOP-002", &resume_tail, vec!["session", "resume"]),
        ];
        for (operation, tail, alias) in cases {
            let mut spelled: Vec<&str> = registered(operation);
            assert!(!spelled.is_empty(), "{operation} has a crosswalk row");
            spelled.extend_from_slice(tail);
            let parsed = parse(&spelled);
            assert!(parsed.is_some(), "{operation}: {spelled:?} parses");
            let mut aliased = alias;
            aliased.extend_from_slice(tail);
            assert_eq!(parse(&aliased), parsed, "{operation}: {aliased:?}");
        }
        assert!(matches!(
            parse(&["session", "orient", "--json", "--root", "/deploy"]),
            Some(FssCommand::Orient(_))
        ));
        assert!(matches!(
            parse(&[
                "session",
                "follow",
                "--json",
                "--root",
                "/deploy",
                "--since",
                FOLLOW_ANCHOR
            ]),
            Some(FssCommand::Follow(_))
        ));
        assert!(matches!(
            parse(&[
                "handoff",
                "--json",
                "--root",
                "/deploy",
                "--session",
                "session:abc"
            ]),
            Some(FssCommand::Session(SessionCommand::Handoff(_)))
        ));
        // The help lists the registered spellings.
        for spelling in [
            "fss session orient",
            "fss session follow",
            "fss handoff --json",
        ] {
            assert!(help_text().contains(spelling), "{spelling}");
        }
    }

    #[test]
    fn session_subcommands_parse_and_refuse_malformed_input() {
        let parse = |args: &[&str]| parse_fss_args(args.iter().map(OsString::from));
        let Ok(FssCommand::Session(SessionCommand::Open(open))) = parse(&[
            "session",
            "open",
            "--json",
            "--root",
            "/deploy",
            "--mission",
            "watch the east door",
            "--objective",
            "know who entered",
        ]) else {
            unreachable!("session open with its required options parses");
        };
        assert_eq!(open.root, PathBuf::from("/deploy"));
        assert_eq!(open.mission, "watch the east door");
        assert_eq!(open.objective, "know who entered");
        assert_eq!(open.view, fss_core::AgentView::Brief);
        assert_eq!(open.budget_tokens, 1_600);
        assert_eq!(open.principal.as_str(), "principal:local-operator");
        let Ok(FssCommand::Session(SessionCommand::Handoff(handoff))) = parse(&[
            "session",
            "handoff",
            "--root=/deploy",
            "--session",
            "session:abc",
            "--note",
            "shift change",
            "--json",
        ]) else {
            unreachable!("session handoff parses");
        };
        assert_eq!(handoff.session.as_str(), "session:abc");
        assert_eq!(handoff.note.as_deref(), Some("shift change"));
        let Ok(command @ FssCommand::Session(SessionCommand::Resume(_))) = parse(&[
            "session",
            "resume",
            "--json",
            "--root",
            "/deploy",
            "--handoff",
            "handoff:abc",
            "--principal",
            "principal:agent-7",
        ]) else {
            unreachable!("session resume parses");
        };
        assert!(command.is_json());
        let refused = |args: &[&str]| parse(args).err().map(|error| error.error_id());
        assert_eq!(
            refused(&["session"]),
            Some(crate::error::ERR_CLI_MISSING_VALUE)
        );
        assert_eq!(
            refused(&["session", "close", "--json"]),
            Some(crate::error::ERR_CLI_UNKNOWN_COMMAND)
        );
        assert_eq!(
            refused(&[
                "session",
                "open",
                "--json",
                "--root",
                "/d",
                "--objective",
                "o"
            ]),
            Some(crate::error::ERR_CLI_MISSING_VALUE)
        );
        assert_eq!(
            refused(&[
                "session",
                "open",
                "--json",
                "--root",
                "/d",
                "--mission",
                "m",
                "--objective",
                "o",
                "--budget-tokens",
                "0",
            ]),
            Some(crate::error::ERR_CLI_MALFORMED_VALUE)
        );
        assert_eq!(
            refused(&[
                "session",
                "handoff",
                "--json",
                "--root",
                "/d",
                "--session",
                "bad id"
            ]),
            Some(crate::error::ERR_CLI_MALFORMED_VALUE)
        );
        assert_eq!(
            refused(&[
                "session",
                "resume",
                "--root",
                "/d",
                "--handoff",
                "handoff:x"
            ]),
            Some(crate::error::ERR_CLI_MISSING_VALUE)
        );
    }

    #[test]
    fn duplicate_json_flag_is_rejected() {
        let result = parse_fss_args([
            OsString::from("capabilities"),
            OsString::from("--json"),
            OsString::from("--json"),
        ]);
        assert!(result.is_err());
        if let Err(err) = result {
            assert_eq!(err.error_id(), crate::error::ERR_CLI_DUPLICATE_OPTION);
        }
    }

    #[test]
    fn unknown_option_is_rejected() {
        let result = parse_fss_args([OsString::from("capabilities"), OsString::from("--xml")]);
        assert!(result.is_err());
        if let Err(err) = result {
            assert_eq!(err.error_id(), crate::error::ERR_CLI_UNKNOWN_OPTION);
        }
    }

    #[test]
    fn global_option_placement_is_rejected() {
        let result = parse_fss_args([OsString::from("--json"), OsString::from("capabilities")]);
        assert!(result.is_err());
        if let Err(err) = result {
            assert_eq!(err.error_id(), crate::error::ERR_CLI_UNKNOWN_OPTION);
        }
    }

    /// Extracts the quoted items of one JSON string array named `key` from flat output.
    fn json_string_array(output: &str, key: &str) -> Vec<String> {
        let marker = format!("\"{key}\":[");
        let Some(start) = output.find(&marker) else {
            return Vec::new();
        };
        let rest = &output[start + marker.len()..];
        let body = &rest[..rest.find(']').unwrap_or(0)];
        body.split(',')
            .map(|item| item.trim_matches('"').to_owned())
            .filter(|item| !item.is_empty())
            .collect()
    }

    #[test]
    fn capabilities_are_disjoint_honestly_scoped_and_name_real_binaries() {
        let output = execute_fss(FssCommand::Capabilities);
        assert!(output.contains("\"status\":\"reference_implementation_unqualified\""));
        assert!(!output.contains("design_skeleton"));
        let qualified = json_string_array(&output, "qualified");
        let implemented = json_string_array(&output, "implemented");
        assert!(
            qualified.is_empty(),
            "unqualified reference status must not claim qualified capabilities without retained passing receipts on HEAD: {qualified:?}"
        );
        for capability in [
            "agent_report_catalog_cli_mcp:retained_detector_zone_metadata",
            "agent_report_catalog_cli_mcp:native_model_invocation_metadata",
            "mvcc_projection_store_and_chunked_packfiles",
            "cloud_archive:chacha20_poly1305_aead_packfile_s3_sigv4_multipart_restore",
            "unified_fss_cli_grammar:14_domains_65_verbs_canonical_handles",
            "live_operator_view:fss_dashboard_live_uds_sse_tui_mvcc_fallback",
            "graph_algorithms_implemented_unqualified:36_of_36",
            "quickstart_v2_layout_onboarding_and_standing_alerts",
        ] {
            assert!(
                implemented.iter().any(|value| value == capability),
                "expected implemented capability {capability}"
            );
        }
        let partial = json_string_array(&output, "partial");
        let missing = json_string_array(&output, "not_implemented");
        for unimplemented in [
            "h265_main10_rext",
            "property_reconstruction",
            "agent_protocol_transport",
            "mcp_remote_authenticated_transport",
        ] {
            assert!(
                missing.iter().any(|value| value == unimplemented),
                "genuinely unimplemented capability must stay in not_implemented: {unimplemented}"
            );
        }
        assert!(
            !implemented.is_empty()
                && !partial.is_empty()
                && !missing.is_empty()
        );
        let mut all: Vec<&String> = qualified
            .iter()
            .chain(&implemented)
            .chain(&partial)
            .chain(&missing)
            .collect();
        let total = all.len();
        all.sort();
        all.dedup();
        assert_eq!(
            all.len(),
            total,
            "a capability may appear in exactly one list"
        );

        let manifest = include_str!("../Cargo.toml");
        for binary in [
            "fss-file",
            "fss-infer",
            "fss-event",
            "fss-archive",
            "fss-lab",
        ] {
            assert!(help_text().contains(binary), "help names {binary}");
            let declared = manifest.contains(&format!("name = \"{binary}\""))
                || std::env::var_os("CARGO_MANIFEST_DIR")
                    .map_or_else(
                        || std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")),
                        std::path::PathBuf::from,
                    )
                    .join(format!("src/bin/{binary}"))
                    .is_dir();
            assert!(
                declared,
                "{binary} named in help must be a real binary target"
            );
        }
    }

    #[test]
    fn quickstart_parse_errors_are_clean_and_not_double_wrapped_or_truncated() {
        let secret_err = parse_fss_args([
            OsString::from("quickstart"),
            OsString::from("rtsp://192.168.1.50:554/stream1"),
            OsString::from("-p=hunter2"),
            OsString::from("--json"),
        ]);
        assert!(secret_err.is_err());
        if let Err(err) = secret_err {
            let text = err.to_string();
            assert!(text.contains("ERR-QUICKSTART-SECRET-001"), "{text}");
            assert!(!text.contains("hunter2"), "{text}");
            assert!(!text.contains("fss.quickstart_error.v1"), "{text}");
            assert!(!text.contains("[truncated]"), "{text}");
        }

        let unknown_err = parse_fss_args([
            OsString::from("quickstart"),
            OsString::from("rtsp://192.168.1.50:554/stream1"),
            OsString::from("--bogus-flag=supersecret"),
            OsString::from("--json"),
        ]);
        assert!(unknown_err.is_err());
        if let Err(err) = unknown_err {
            let text = err.to_string();
            assert!(text.contains("--bogus-flag=[redacted]"), "{text}");
            assert!(!text.contains("supersecret"), "{text}");
            assert!(!text.contains("fss.quickstart_error.v1"), "{text}");
            assert!(!text.contains("[truncated]"), "{text}");
        }
    }
}
