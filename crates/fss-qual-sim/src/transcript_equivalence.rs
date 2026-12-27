#![forbid(unsafe_code)]
//! Direct Rust API, CLI, and MCP transcript-equivalence harness (`FSS-235`).
//!
//! Semantic plane: `"cognition"` (pure deterministic projection, normalization,
//! comparison, and cryptographic receipt generation over surface transcripts;
//! this module never executes external effects and never grants effect
//! authority — `grants_effect_authority` is always `false`).
//!
//! # Guarantees
//! - Every surface response (`RustApi`, `Cli`, `Mcp`) is strictly parsed with
//!   `fss_core::json_input::parse_mcp_reply` under bounded byte ceilings
//!   (`MAX_SURFACE_OUTPUT_BYTES = 4 MiB`).
//! - Validate the closed `effectivePrivacyProjection` on each agent response
//!   before comparison. Even on independent clones, its values must agree
//!   without token substitutions or omission of nested fields.
//! - Task-critical semantic coordinates — `schema`, `operationId`, `outcome`,
//!   `errorId`, `epistemicState`, `completeness`, `principalId`,
//!   `effectiveViewId`, `effectiveCapabilities`, `payloadSchema`,
//!   `contractBasis`, `worldEnvelope` digest, `affordances` (control-envelope
//!   robustness classes), `warnings`, `contradictions`, `degradation`,
//!   `recoveryClass`, `safeRetry`, `resnapshotRequired`, `doctor` verdict, and
//!   `activePolicyMutation` — are **protected** and can never be stripped by
//!   any [`NormalizationPolicy`].
//! - Under [`NormalizationPolicy::exact`], **zero** keys are ignored: all three
//!   surfaces must match bit-for-bit on canonical sorted JSON as well as on
//!   `payloadDigest` and `decisionFingerprint`.
//! - Under [`NormalizationPolicy::stateful_clone`], wall-clock timestamps and
//!   instance-scoped identifiers produced by three independent deployment
//!   clones may be normalized while preserving every semantic invariant,
//!   epistemic cell, contradiction, warning, coverage boundary, execution
//!   boundary, and control-envelope classification.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::time::Instant;

use fss_core::json_input::{Value, parse_mcp_reply};
use fss_core::{CanonicalEncoder, ContentDigest};

use fss_cli::agent_json::{array, object, optional_string, string, strings};
use fss_cli::crosswalk::response::{ResponseStatus, validate_live_response};
use fss_cli::diagnostic::escape_json_str;
use fss_cli::fss_cmd::{execute_live_fss_with_exit, parse_fss_args};

/// Maximum number of transcript steps admitted into one equivalence report.
pub const MAX_TRANSCRIPT_STEPS: usize = 256;
/// Maximum UTF-8 byte length admitted for a single surface response (4 MiB).
pub const MAX_SURFACE_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of volatile keys in a custom normalization policy.
pub const MAX_IGNORED_KEYS: usize = 128;
/// Maximum number of literal string substitutions per surface.
pub const MAX_TOKEN_SUBSTITUTIONS: usize = 32;

// Non-wire internal domain tags (intentionally not registered `fss.*.v1` wire schemas).
const CANONICAL_JSON_HASH_TAG: &str = "transcript-equivalence-canonical-json-v1";
const CONTRACT_BASIS_HASH_TAG: &str = "transcript-equivalence-contract-basis-v1";
const STEP_RECEIPT_HASH_TAG: &str = "transcript-equivalence-step-v1";
const REPORT_RECEIPT_HASH_TAG: &str = "transcript-equivalence-report-v1";

/// Keys that carry epistemic, authority, safety, outcome, or control-envelope
/// meaning and therefore **cannot** be stripped by any [`NormalizationPolicy`].
pub const PROTECTED_SEMANTIC_KEYS: &[&str] = &[
    "schema",
    "operationId",
    "outcome",
    "errorId",
    "epistemicState",
    "completeness",
    "principalId",
    "effectiveViewId",
    "effectiveCapabilities",
    "effectivePrivacyProjection",
    "purpose",
    "policyGenerationId",
    "allowedDomains",
    "redactedDomains",
    "payloadSchema",
    "contractBasis",
    "warnings",
    "contradictions",
    "degradation",
    "affordances",
    "recoveryClass",
    "safeRetry",
    "resnapshotRequired",
    "verdict",
    "possibly_stale",
    "state",
    "activePolicyMutation",
    "knowledgeState",
    "provenanceClass",
    "hypothesisDisposition",
    "notObservableDomain",
    "omittedCount",
    "omissionReasons",
    "stopReason",
    "executionBoundary",
    "preservedTruth",
    "possiblyOccurred",
    "worldEnvelope",
    "worldEnvelopeDigest",
];

/// Public control-plane execution surface participating in equivalence proof.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SurfaceKind {
    /// Direct in-process Rust library API (`parse_fss_args` + `execute_live_fss_with_exit`).
    RustApi,
    /// Standalone `fss` CLI binary over OS argv and stdout/exit code.
    Cli,
    /// Standalone `fss-mcp` stdio JSON-RPC 2.0 server (`tools/call`).
    Mcp,
    /// Universal `fss/1` `AgentRequestEnvelope`/`AgentResponseEnvelope` dispatch (`FSS-242`).
    EnvelopeDispatch,
}

impl SurfaceKind {
    /// Canonical stable surface name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RustApi => "rust_api",
            Self::Cli => "cli",
            Self::Mcp => "mcp",
            Self::EnvelopeDispatch => "envelope_dispatch",
        }
    }

    /// Stable canonical identifier used by receipt digests (`surface.*`).
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::RustApi => "surface.rust_api",
            Self::Cli => "surface.cli_binary",
            Self::Mcp => "surface.mcp_stdio",
            Self::EnvelopeDispatch => "surface.envelope_dispatch",
        }
    }

    /// Canonical tag byte for binary receipt encoding.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::RustApi => 1,
            Self::Cli => 2,
            Self::Mcp => 3,
            Self::EnvelopeDispatch => 4,
        }
    }
}

impl fmt::Display for SurfaceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable error identity for transcript-equivalence harness validation and execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EquivalenceError {
    /// A surface response exceeded `MAX_SURFACE_OUTPUT_BYTES` or was empty.
    OutputBudgetExceeded {
        /// Surface whose output violated bounds.
        surface: SurfaceKind,
        /// Observed byte length.
        observed_bytes: usize,
        /// Maximum admitted byte length.
        max_bytes: usize,
    },
    /// A surface response was not valid strict JSON (or not a JSON object).
    InvalidSurfaceJson {
        /// Surface whose output failed strict JSON parsing.
        surface: SurfaceKind,
        /// Safe diagnostic detail (never raw secret bytes).
        detail: String,
    },
    /// The caller tried to ignore a protected semantic key or exceed policy bounds.
    InvalidNormalizationPolicy {
        /// Safe diagnostic detail.
        detail: String,
    },
    /// Direct Rust API command parsing failed.
    RustApiParseFailed {
        /// Stable CLI error ID from `parse_fss_args`.
        error_id: String,
        /// Safe diagnostic detail.
        detail: String,
    },
    /// Report step count was zero or exceeded `MAX_TRANSCRIPT_STEPS`.
    InvalidStepCount {
        /// Observed step count.
        observed: usize,
        /// Maximum admitted step count.
        max: usize,
    },
}

impl EquivalenceError {
    /// Stable registered-style error class identifier.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::OutputBudgetExceeded { .. } => "EQUIV-OUTPUT-BUDGET",
            Self::InvalidSurfaceJson { .. } => "EQUIV-INVALID-JSON",
            Self::InvalidNormalizationPolicy { .. } => "EQUIV-INVALID-POLICY",
            Self::RustApiParseFailed { .. } => "EQUIV-RUST-API-PARSE",
            Self::InvalidStepCount { .. } => "EQUIV-INVALID-STEPS",
        }
    }
}

impl fmt::Display for EquivalenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputBudgetExceeded {
                surface,
                observed_bytes,
                max_bytes,
            } => write!(
                f,
                "{}: {surface} output size {observed_bytes} bytes violates 1..={max_bytes}",
                self.code()
            ),
            Self::InvalidSurfaceJson { surface, detail } => {
                write!(f, "{}: {surface} JSON error: {detail}", self.code())
            }
            Self::InvalidNormalizationPolicy { detail } => {
                write!(f, "{}: {detail}", self.code())
            }
            Self::RustApiParseFailed { error_id, detail } => {
                write!(f, "{}: {error_id}: {detail}", self.code())
            }
            Self::InvalidStepCount { observed, max } => {
                write!(
                    f,
                    "{}: step count {observed} outside 1..={max}",
                    self.code()
                )
            }
        }
    }
}

impl Error for EquivalenceError {}

/// Explicit, fail-closed normalization policy governing cross-surface comparison.
///
/// Protected semantic keys (`PROTECTED_SEMANTIC_KEYS`) can never be ignored.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizationPolicy {
    /// Policy mode name for receipts and logs (`"exact"` or `"stateful_clone"`).
    pub mode: String,
    /// Keys recursively stripped before canonical JSON hashing (must never intersect
    /// [`PROTECTED_SEMANTIC_KEYS`]).
    pub ignored_keys: BTreeSet<String>,
    /// Whether `payloadDigest` is permitted to differ across independently timed clones.
    pub ignore_payload_digest: bool,
    /// Whether `decisionFingerprint` is permitted to differ across independently timed clones.
    pub ignore_decision_fingerprint: bool,
    /// Whether `approvalDigest` is permitted to differ across independently timed clones.
    pub ignore_approval_digest: bool,
}

impl NormalizationPolicy {
    /// Exact zero-stripping equivalence mode for read-only, query, explain,
    /// follow, doctor, and refusal comparisons against one shared deployment.
    #[must_use]
    pub fn exact() -> Self {
        Self {
            mode: "exact".to_owned(),
            ignored_keys: BTreeSet::new(),
            ignore_payload_digest: false,
            ignore_decision_fingerprint: false,
            ignore_approval_digest: false,
        }
    }

    /// Controlled stateful-clone equivalence mode for three bit-identical
    /// isolated deployment clones executing stateful session/case/effect/handoff
    /// mutations at distinct host wall-clock instants.
    ///
    /// Strips ONLY wall-clock nanosecond timestamps and host-clock-derived
    /// instance identifiers/digests while preserving every semantic invariant,
    /// epistemic state, contradiction, warning, coverage witness, execution
    /// boundary, and affordance classification.
    #[must_use]
    pub fn stateful_clone() -> Self {
        let ignored_keys = [
            "createdAtNs",
            "updatedAtNs",
            "openedAtNs",
            "issuedAtNs",
            "expiresAtNs",
            "expiryNs",
            "validUntilNs",
            "decisionDeadlineNs",
            "deadlineNs",
            "admissionTimeNs",
            "admittedAtNs",
            "leaseExpiresAtNs",
            "watermarkNs",
            "lastSeenAtNs",
            "recordedAtNs",
            "evaluatedAtNs",
            "observedAtNs",
            "publishedAtNs",
            "closedAtNs",
            "dispatchedAtNs",
            "reconciledAtNs",
            "cancelledAtNs",
            "preparedAtNs",
            "committedNs",
            "observedNs",
            "preparedNs",
            "requestedNs",
            "verifiedNs",
            "retentionUntilNs",
            "reviewAfterNs",
            "resultDigest",
            "requestId",
            "requestDigest",
            "responseId",
            "traceId",
            "taskId",
            "sessionId",
            "sourceSessionId",
            "missionId",
            "workspaceId",
            "handoffId",
            "handoffRoot",
            "planId",
            "claimId",
            "findingId",
            "proposalId",
            "feedbackId",
            "episodeId",
            "objectiveId",
            "objectiveDigest",
            "worldEnvelopeId",
            "envelopeId",
            "envelopeDigest",
            "packId",
            "packDigest",
            "receiptId",
            "publicationReceiptId",
            "idempotencyKey",
            "compressionReceiptId",
            "sessionCapsuleDigest",
            "situationCapsuleDigest",
            "situationCapsuleRoot",
            "situationFingerprint",
            "situationFrameDigest",
            "selectionFrontierDigest",
            "decisionPathDigest",
            "hypothesisWorkspaceDigest",
            "decisionDigest",
            "decisionFingerprint",
            "payloadDigest",
            "proofPointers",
            "revisionDigest",
            "handoffDigest",
            "capsuleDigest",
            "episodeDigest",
            "proposalDigest",
            "feedbackDigest",
            "planDigest",
            "receiptDigest",
            "objectDigest",
            "outputDigest",
            "witnessDigest",
            "unresolvedOutcomeRoot",
            "continuation",
            "cursor",
            "anchorToken",
            "authorityRoot",
            "stateRoot",
            "digest",
            "leaseId",
            "fencingToken",
            "incarnation",
            "networkBytes",
            "latencyMs",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        Self {
            mode: "stateful_clone".to_owned(),
            ignored_keys,
            ignore_payload_digest: true,
            ignore_decision_fingerprint: true,
            ignore_approval_digest: false,
        }
    }

    /// Validates that no protected semantic key is ignored and all policy bounds hold.
    pub fn validate(&self) -> Result<(), EquivalenceError> {
        if self.mode.is_empty() || self.mode.len() > 64 || self.mode.chars().any(char::is_control) {
            return Err(EquivalenceError::InvalidNormalizationPolicy {
                detail: "policy mode must be 1..=64 control-free characters".to_owned(),
            });
        }
        if self.ignored_keys.len() > MAX_IGNORED_KEYS {
            return Err(EquivalenceError::InvalidNormalizationPolicy {
                detail: format!(
                    "ignored_keys length {} exceeds {MAX_IGNORED_KEYS}",
                    self.ignored_keys.len()
                ),
            });
        }
        for key in &self.ignored_keys {
            if key.is_empty() || key.len() > 128 || key.chars().any(char::is_control) {
                return Err(EquivalenceError::InvalidNormalizationPolicy {
                    detail: "ignored_keys entries must be 1..=128 control-free characters"
                        .to_owned(),
                });
            }
            if PROTECTED_SEMANTIC_KEYS.contains(&key.as_str()) {
                return Err(EquivalenceError::InvalidNormalizationPolicy {
                    detail: format!(
                        "refused policy attempting to strip protected semantic key `{key}`"
                    ),
                });
            }
        }
        Ok(())
    }

    /// Deterministic digest of the policy configuration itself.
    #[must_use]
    pub fn policy_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("normalization-policy-v1");
        enc.text(&self.mode);
        enc.bool(self.ignore_payload_digest);
        enc.bool(self.ignore_decision_fingerprint);
        enc.bool(self.ignore_approval_digest);
        enc.u64(self.ignored_keys.len() as u64);
        for key in &self.ignored_keys {
            enc.text(key);
        }
        ContentDigest::sha256(&enc.finish())
    }
}

/// Optional per-surface literal token substitutions applied to string leaves
/// during canonical JSON projection (for example replacing each stateful clone's
/// concrete `session_id` or temporary deployment root with a canonical placeholder
/// like `<SESSION_ID>` or `<DEPLOY_ROOT>` so prose/executionBoundary/affordance
/// checks remain strict across isolated clones).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TokenNormalizer {
    replacements: Vec<(String, String)>,
    normalize_embedded_unix_ns: bool,
    normalize_embedded_sha256: bool,
    normalize_instance_ids: bool,
}

impl TokenNormalizer {
    /// Empty no-op normalizer (leaves every string byte untouched).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            replacements: Vec::new(),
            normalize_embedded_unix_ns: false,
            normalize_embedded_sha256: false,
            normalize_instance_ids: false,
        }
    }

    /// Stateful-clone normalizer for three isolated deployment clones executing
    /// host-clock-timed mutations at distinct wall-clock instants.
    ///
    /// Masks ONLY:
    /// - standalone 19-digit Unix nanosecond timestamps -> `<UNIX_NS>`,
    /// - `sha256:<64 lower-hex>` publication digests inside prose -> `<SHA256>`, and
    /// - wall-clock-seeded hex instance IDs (`session:`, `mission:`, `handoff:`,
    ///   `plan:`, `claim:`, `feedback:`, `episode:`, `proposal:`, `worlds:`,
    ///   `capsule:`, `frame:`, `pack:`, `receipt:`, `obj:`) -> `<prefix>:<HEX_ID>`.
    ///
    /// Never used in [`NormalizationPolicy::exact`] mode; all semantic invariants
    /// and deterministic content approvals remain compared verbatim.
    #[must_use]
    pub const fn stateful_clone() -> Self {
        Self {
            replacements: Vec::new(),
            normalize_embedded_unix_ns: true,
            normalize_embedded_sha256: true,
            normalize_instance_ids: true,
        }
    }

    /// Returns `true` when this normalizer performs zero literal substitutions
    /// and zero heuristic token masking.
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.replacements.is_empty()
            && !self.normalize_embedded_unix_ns
            && !self.normalize_embedded_sha256
            && !self.normalize_instance_ids
    }

    /// Adds a literal `(needle, placeholder)` substitution.
    pub fn push(
        &mut self,
        needle: impl Into<String>,
        placeholder: impl Into<String>,
    ) -> Result<(), EquivalenceError> {
        let needle = needle.into();
        let placeholder = placeholder.into();
        if needle.is_empty() || placeholder.is_empty() {
            return Err(EquivalenceError::InvalidNormalizationPolicy {
                detail: "token substitution needle and placeholder must be non-empty".to_owned(),
            });
        }
        if self.replacements.len() >= MAX_TOKEN_SUBSTITUTIONS {
            return Err(EquivalenceError::InvalidNormalizationPolicy {
                detail: format!("token substitutions exceed {MAX_TOKEN_SUBSTITUTIONS}"),
            });
        }
        self.replacements.push((needle, placeholder));
        Ok(())
    }

    fn apply(&self, input: &str) -> String {
        let mut out = input.to_owned();
        for (needle, placeholder) in &self.replacements {
            if out.contains(needle.as_str()) {
                out = out.replace(needle.as_str(), placeholder.as_str());
            }
        }
        if self.normalize_embedded_sha256 {
            out = mask_embedded_sha256(&out);
        }
        if self.normalize_instance_ids {
            out = mask_instance_hex_ids(&out);
            out = mask_anchor_binding_hashes(&out);
        }
        if self.normalize_embedded_unix_ns {
            out = mask_embedded_unix_ns(&out);
        }
        out
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Masks ONLY the trailing 64-hex binding digest of `anchor:<16hex>:<commit>:<effects>:<64hex>`
/// while preserving `<site>:<commit>:<effects>` verbatim so commit/effect drift still fails closed.
fn mask_anchor_binding_hashes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        let prev_is_word = i > 0 && is_word_byte(bytes[i - 1]);
        if !prev_is_word && input[i..].starts_with("anchor:") {
            let tail = &input[i..];
            // anchor:<16hex>:<digits>:<e<digits>|none>:<64hex>
            let mut segs = tail.splitn(6, ':');
            if let (Some("anchor"), Some(site), Some(commit), Some(effects), Some(rest)) = (
                segs.next(),
                segs.next(),
                segs.next(),
                segs.next(),
                segs.next(),
            ) {
                let binding_candidate = rest.as_bytes();
                let is_lower_hex = |s: &[u8]| {
                    s.iter()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
                };
                if site.len() == 16
                    && is_lower_hex(site.as_bytes())
                    && !commit.is_empty()
                    && commit.bytes().all(|b| b.is_ascii_digit())
                    && (effects == "none"
                        || effects.strip_prefix('e').is_some_and(|d| {
                            !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
                        }))
                    && binding_candidate.len() >= 64
                    && is_lower_hex(&binding_candidate[..64])
                    && (binding_candidate.len() == 64 || !binding_candidate[64].is_ascii_hexdigit())
                {
                    let prefix_len = 7 + site.len() + 1 + commit.len() + 1 + effects.len() + 1;
                    out.push_str(&input[i..i + prefix_len]);
                    out.push_str("<ANCHOR_BINDING>");
                    i += prefix_len + 64;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn mask_embedded_sha256(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        let prev_is_word = i > 0 && is_word_byte(bytes[i - 1]);
        if !prev_is_word && input[i..].starts_with("sha256:") && i + 7 + 64 <= bytes.len() {
            let hex = &bytes[i + 7..i + 7 + 64];
            let next_is_hex = i + 7 + 64 < bytes.len() && bytes[i + 7 + 64].is_ascii_hexdigit();
            if !next_is_hex
                && hex
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            {
                out.push_str("<SHA256>");
                i += 7 + 64;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn mask_instance_hex_ids(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "session:",
        "mission:",
        "handoff:",
        "plan:",
        "claim:",
        "finding:",
        "feedback:",
        "episode:",
        "proposal:",
        "worlds:",
        "capsule:",
        "frame:",
        "pack:",
        "receipt:",
        "obj:",
        "alert-wire-",
        "episode-",
        "feedback-",
        "handoff-",
        "plan-",
        "session-",
    ];
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        let mut matched = false;
        let prev_is_word = i > 0 && is_word_byte(bytes[i - 1]);
        if !prev_is_word {
            for prefix in PREFIXES {
                if input[i..].starts_with(prefix) {
                    let hex_start = i + prefix.len();
                    let mut hex_end = hex_start;
                    while hex_end < bytes.len()
                        && (bytes[hex_end].is_ascii_digit()
                            || (b'a'..=b'f').contains(&bytes[hex_end]))
                    {
                        hex_end += 1;
                    }
                    let hex_len = hex_end - hex_start;
                    let next_is_alnum =
                        hex_end < bytes.len() && bytes[hex_end].is_ascii_alphanumeric();
                    if hex_len >= 16 && !next_is_alnum {
                        out.push_str(prefix);
                        out.push_str("<HEX_ID>");
                        i = hex_end;
                        matched = true;
                        break;
                    }
                }
            }
        }
        if !matched {
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Replaces standalone 19-digit Unix nanosecond timestamps (`2020..2039`) inside
/// prose strings with `<UNIX_NS>` without touching hex digests or shorter numbers.
fn mask_embedded_unix_ns(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let slice = &input[start..i];
            let prev_is_hex_or_word =
                start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            let next_is_hex_or_word =
                i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_');
            let is_unix_ns = slice.len() == 19
                && !prev_is_hex_or_word
                && !next_is_hex_or_word
                && slice.parse::<u64>().is_ok_and(|ns| {
                    (1_600_000_000_000_000_000..=2_200_000_000_000_000_000).contains(&ns)
                });
            if is_unix_ns {
                out.push_str("<UNIX_NS>");
            } else {
                out.push_str(slice);
            }
        } else {
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Extracted control-envelope affordance classification (`(affordanceId, robustnessClass)`).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AffordanceClassification {
    /// Registered affordance identifier.
    pub affordance_id: String,
    /// Control-envelope robustness class (`robust`, `conditional`, `information_gathering`,
    /// `wait_and_watch`, `blocked`, `unavailable`, etc.).
    pub robustness_class: String,
}

/// Extracted typed semantic projection of one surface execution response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticProjection {
    /// Which public surface produced this response.
    pub surface: SurfaceKind,
    /// Whether the surface reported an error outcome (non-zero CLI exit or MCP `isError`).
    pub is_error: bool,
    /// Top-level JSON `schema` identifier (`fss.agent_response_envelope.v1` or `fss.doctor.v1`).
    pub schema: String,
    /// Registered operation ID (`AOP-001`..`AOP-014`) when present.
    pub operation_id: Option<String>,
    /// Envelope `outcome` (`ok`, `refused`, `partial`, `waiting`, `indeterminate`, ...).
    pub outcome: Option<String>,
    /// Registered `ERR-*` identity when present.
    pub error_id: Option<String>,
    /// Envelope `epistemicState` when present.
    pub epistemic_state: Option<String>,
    /// Envelope `completeness` when present.
    pub completeness: Option<String>,
    /// Audited `principalId` when present.
    pub principal_id: Option<String>,
    /// Effective `AVIEW-*` view identity when present.
    pub effective_view_id: Option<String>,
    /// Sorted effective capability grants when present.
    pub effective_capabilities: Vec<String>,
    /// Inner `payloadSchema` when present.
    pub payload_schema: Option<String>,
    /// Envelope `payloadDigest` when present.
    pub payload_digest: Option<String>,
    /// Envelope `decisionFingerprint` when present.
    pub decision_fingerprint: Option<String>,
    /// Exact canonical hash of `contractBasis` when present.
    pub contract_basis_digest: Option<ContentDigest>,
    /// Inner `worldEnvelopeDigest` when present in `payload`.
    pub world_envelope_digest: Option<String>,
    /// Sorted control-envelope `(affordanceId, robustnessClass)` entries.
    pub control_envelope: Vec<AffordanceClassification>,
    /// Normalized sorted envelope warnings.
    pub warnings: Vec<String>,
    /// Normalized sorted envelope contradictions.
    pub contradictions: Vec<String>,
    /// Normalized sorted envelope degradation dimensions.
    pub degradation: Vec<String>,
    /// Envelope `recoveryClass` when present.
    pub recovery_class: Option<String>,
    /// Envelope `safeRetry` policy when present.
    pub safe_retry: Option<String>,
    /// Envelope `resnapshotRequired` flag when present.
    pub resnapshot_required: Option<bool>,
    /// `fss.doctor.v1` `verdict` when present.
    pub doctor_verdict: Option<String>,
    /// `fss.doctor.v1` `possibly_stale` when present.
    pub doctor_possibly_stale: Option<bool>,
    /// Inner payload `state` (for operation receipts / plans / cases) when present.
    pub payload_state: Option<String>,
    /// Inner `activePolicyMutation` flag (for feedback proposals) when present.
    pub active_policy_mutation: Option<bool>,
    /// Exact approval digest extracted from `payload.approvalDigest` when present.
    pub approval_digest: Option<String>,
    /// Canonical SHA-256 of the sorted, policy-normalized full JSON document.
    pub canonical_payload_digest: ContentDigest,
    /// Canonical normalized JSON string (retained in memory for exact diff pinpointing).
    pub canonical_json: String,
    /// Raw UTF-8 response byte length.
    pub raw_bytes: usize,
    /// Wall-clock surface execution latency in microseconds (diagnostic only; never hashed into equivalence).
    pub elapsed_us: u64,
}

/// One exact field-level semantic divergence detected across surfaces.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EquivalenceMismatch {
    /// Zero-based step index inside the transcript.
    pub step_index: usize,
    /// Human-readable step label.
    pub step_label: String,
    /// Semantic field name that diverged.
    pub field: String,
    /// Observed value on the Direct Rust API surface.
    pub rust_api: String,
    /// Observed value on the CLI binary surface.
    pub cli: String,
    /// Observed value on the MCP stdio server surface.
    pub mcp: String,
}

impl EquivalenceMismatch {
    /// Deterministic JSON rendering of a mismatch row.
    #[must_use]
    pub fn to_json(&self) -> String {
        object(&[
            ("stepIndex", self.step_index.to_string()),
            ("stepLabel", string(&self.step_label)),
            ("field", string(&self.field)),
            ("rustApi", string(&self.rust_api)),
            ("cli", string(&self.cli)),
            ("mcp", string(&self.mcp)),
        ])
    }
}

/// Three-surface comparison record for one transcript step.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StepEquivalenceRow {
    /// Zero-based step index inside the transcript.
    pub step_index: usize,
    /// Human-readable step label (e.g., `"AOP-003 orient brief"`).
    pub step_label: String,
    /// Expected registered operation ID (e.g., `"AOP-003"` or `"AOP-014"`).
    pub expected_operation_id: String,
    /// Normalization policy mode used for this step.
    pub policy_mode: String,
    /// Digest of the normalization policy.
    pub policy_digest: ContentDigest,
    /// Direct Rust API semantic projection.
    pub rust_api: SemanticProjection,
    /// Live CLI binary semantic projection.
    pub cli: SemanticProjection,
    /// Live MCP stdio server semantic projection.
    pub mcp: SemanticProjection,
    /// Whether all three surfaces matched on every protected and policy-active field.
    pub equivalent: bool,
    /// Exact field-level mismatches (empty iff `equivalent == true`).
    pub mismatches: Vec<EquivalenceMismatch>,
    /// Deterministic SHA-256 receipt of this step's semantic comparison (excludes volatile timing).
    pub step_digest: ContentDigest,
}

impl StepEquivalenceRow {
    /// Deterministic JSON rendering of this step record.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mismatch_json: Vec<String> = self
            .mismatches
            .iter()
            .map(EquivalenceMismatch::to_json)
            .collect();
        object(&[
            ("stepIndex", self.step_index.to_string()),
            ("stepLabel", string(&self.step_label)),
            ("expectedOperationId", string(&self.expected_operation_id)),
            ("policyMode", string(&self.policy_mode)),
            ("policyDigest", string(&self.policy_digest.to_text())),
            ("equivalent", self.equivalent.to_string()),
            ("stepDigest", string(&self.step_digest.to_text())),
            ("schema", string(&self.rust_api.schema)),
            ("outcome", optional_string(self.rust_api.outcome.as_deref())),
            (
                "errorId",
                optional_string(self.rust_api.error_id.as_deref()),
            ),
            (
                "payloadSchema",
                optional_string(self.rust_api.payload_schema.as_deref()),
            ),
            (
                "canonicalPayloadDigest",
                string(&self.rust_api.canonical_payload_digest.to_text()),
            ),
            (
                "latenciesUs",
                object(&[
                    ("rustApi", self.rust_api.elapsed_us.to_string()),
                    ("cli", self.cli.elapsed_us.to_string()),
                    ("mcp", self.mcp.elapsed_us.to_string()),
                ]),
            ),
            (
                "rawBytes",
                object(&[
                    ("rustApi", self.rust_api.raw_bytes.to_string()),
                    ("cli", self.cli.raw_bytes.to_string()),
                    ("mcp", self.mcp.raw_bytes.to_string()),
                ]),
            ),
            ("mismatches", array(&mismatch_json)),
        ])
    }
}

/// Complete multi-step 3-surface transcript-equivalence verification report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TranscriptEquivalenceReport {
    /// Ordered step-level comparison rows.
    pub steps: Vec<StepEquivalenceRow>,
    /// Distinct registered `AOP-*` operations proved in this transcript.
    pub operations_covered: BTreeSet<String>,
    /// Total mismatches across all steps.
    pub total_mismatches: usize,
    /// `true` iff every step matched cleanly across Rust API, CLI, and MCP.
    pub equivalent: bool,
    /// Always `false`: transcript verification is pure cognition and never grants effect authority.
    pub grants_effect_authority: bool,
    /// Deterministic SHA-256 digest over all step receipts and aggregate verdict.
    pub transcript_digest: ContentDigest,
}

impl TranscriptEquivalenceReport {
    /// Deterministic JSON rendering suitable for `CAPLOG` / retained proof artifacts.
    #[must_use]
    pub fn to_json(&self) -> String {
        let step_json: Vec<String> = self.steps.iter().map(StepEquivalenceRow::to_json).collect();
        let ops: Vec<&str> = self.operations_covered.iter().map(String::as_str).collect();
        object(&[
            ("reportKind", string("fss.transcript_equivalence_report")),
            ("stepCount", self.steps.len().to_string()),
            ("operationsCovered", strings(ops)),
            ("totalMismatches", self.total_mismatches.to_string()),
            ("equivalent", self.equivalent.to_string()),
            (
                "grantsEffectAuthority",
                self.grants_effect_authority.to_string(),
            ),
            (
                "transcriptDigest",
                string(&self.transcript_digest.to_text()),
            ),
            ("steps", array(&step_json)),
        ])
    }
}

/// Recursively renders `value` as deterministic sorted-key canonical JSON,
/// omitting ONLY object keys listed in `ignored_keys` and applying optional
/// literal string substitutions via `tokens`.
#[must_use]
pub fn render_canonical_json_normalized(
    value: &Value,
    ignored_keys: &BTreeSet<String>,
    tokens: &TokenNormalizer,
) -> String {
    let mut out = String::new();
    write_canonical_value(value, ignored_keys, tokens, &mut out);
    out
}

fn write_canonical_value(
    value: &Value,
    ignored_keys: &BTreeSet<String>,
    tokens: &TokenNormalizer,
    out: &mut String,
) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(n),
        Value::Text(s) => {
            let normalized = tokens.apply(s);
            out.push('"');
            out.push_str(&escape_json_str(&normalized));
            out.push('"');
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, ignored_keys, tokens, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // `BTreeMap` iterates in deterministic lexicographical key order.
            out.push('{');
            let mut first = true;
            for (key, val) in map {
                if ignored_keys.contains(key.as_str()) {
                    continue;
                }
                if !first {
                    out.push(',');
                }
                first = false;
                out.push('"');
                out.push_str(&escape_json_str(key));
                out.push_str("\":");
                if key == "effectivePrivacyProjection" {
                    write_canonical_value(val, &BTreeSet::new(), &TokenNormalizer::none(), out);
                } else {
                    write_canonical_value(val, ignored_keys, tokens, out);
                }
            }
            out.push('}');
        }
    }
}

fn valid_response_privacy(schema: &str, root: &BTreeMap<String, Value>) -> bool {
    schema != fss_core::AgentResponseEnvelope::SCHEMA
        || root
            .get("effectivePrivacyProjection")
            .is_some_and(fss_core::agent_response::valid_response_privacy_projection)
}

// The v1 step digest covers a reduced projection. Compare the original
// privacy objects before accepting a step, without disclosing their contents.
pub(crate) fn verify_privacy_parity(
    step: &str,
    reference: &Value,
    other: &Value,
    surface: SurfaceKind,
) -> Result<(), TranscriptEquivalenceError> {
    fn privacy(response: &Value) -> Option<&Value> {
        response.object()?.get("effectivePrivacyProjection")
    }
    if privacy(reference) != privacy(other) {
        return Err(TranscriptEquivalenceError::SurfaceSemanticDivergence {
            step: step.to_owned(),
            detail: format!("effectivePrivacyProjection differs between Rust API and {surface:?}"),
        });
    }
    Ok(())
}

/// Strictly parses and projects one raw surface JSON response into a [`SemanticProjection`].
pub fn project_surface_response(
    surface: SurfaceKind,
    is_error: bool,
    raw_json: &str,
    elapsed_us: u64,
    policy: &NormalizationPolicy,
    tokens: &TokenNormalizer,
) -> Result<SemanticProjection, EquivalenceError> {
    project_observed_response(
        surface,
        ResponseStatus::ErrorFlag(is_error),
        raw_json,
        elapsed_us,
        policy,
        tokens,
    )
}

/// Check the process code or typed exit before reducing it to a success bit.
pub fn project_observed_response(
    surface: SurfaceKind,
    status: ResponseStatus,
    raw_json: &str,
    elapsed_us: u64,
    policy: &NormalizationPolicy,
    tokens: &TokenNormalizer,
) -> Result<SemanticProjection, EquivalenceError> {
    let is_error = status.is_error();
    policy.validate()?;
    if policy.mode == "exact" && !tokens.is_noop() {
        return Err(EquivalenceError::InvalidNormalizationPolicy {
            detail: "exact normalization policy forbids non-empty or heuristic TokenNormalizer"
                .to_owned(),
        });
    }
    let trimmed = raw_json.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SURFACE_OUTPUT_BYTES {
        return Err(EquivalenceError::OutputBudgetExceeded {
            surface,
            observed_bytes: trimmed.len(),
            max_bytes: MAX_SURFACE_OUTPUT_BYTES,
        });
    }
    let parsed = parse_mcp_reply(trimmed).map_err(|err| EquivalenceError::InvalidSurfaceJson {
        surface,
        detail: err.to_string(),
    })?;
    let root = parsed
        .object()
        .ok_or_else(|| EquivalenceError::InvalidSurfaceJson {
            surface,
            detail: "top-level surface response must be a JSON object".to_owned(),
        })?;

    let schema = root
        .get("schema")
        .and_then(Value::text)
        .ok_or_else(|| EquivalenceError::InvalidSurfaceJson {
            surface,
            detail: "top-level response is missing string field `schema`".to_owned(),
        })?
        .to_owned();

    if !valid_response_privacy(&schema, root) {
        return Err(EquivalenceError::InvalidSurfaceJson {
            surface,
            detail: "invalid effectivePrivacyProjection for agent response v1".to_owned(),
        });
    }
    if schema == fss_core::AgentResponseEnvelope::SCHEMA {
        validate_live_response(root, Some(status)).map_err(|detail| {
            EquivalenceError::InvalidSurfaceJson {
                surface,
                detail: detail.to_owned(),
            }
        })?;
    }
    let contract_basis_digest = root.get("contractBasis").map(|basis| {
        let canonical =
            render_canonical_json_normalized(basis, &BTreeSet::new(), &TokenNormalizer::none());
        let mut enc = CanonicalEncoder::new();
        enc.text(CONTRACT_BASIS_HASH_TAG);
        enc.text(&canonical);
        ContentDigest::sha256(&enc.finish())
    });

    let payload = root.get("payload").and_then(Value::object);
    let world_envelope_digest = extract_world_envelope_digest(payload);
    let approval_digest = payload
        .and_then(|p| p.get("approvalDigest"))
        .and_then(Value::text)
        .map(str::to_owned);
    let payload_state = payload
        .and_then(|p| p.get("state"))
        .and_then(Value::text)
        .map(str::to_owned);
    let active_policy_mutation = payload
        .and_then(|p| p.get("activePolicyMutation"))
        .and_then(Value::boolean);

    let mut effective_capabilities =
        extract_string_array(root.get("effectiveCapabilities"), tokens);
    effective_capabilities.sort();

    let mut warnings = extract_string_array(root.get("warnings"), tokens);
    warnings.sort();

    let mut contradictions = extract_string_array(root.get("contradictions"), tokens);
    contradictions.sort();

    let mut degradation = extract_string_array(root.get("degradation"), tokens);
    degradation.sort();

    let mut control_envelope = extract_control_envelope(root.get("affordances"), tokens);
    control_envelope.sort();

    let canonical_json = render_canonical_json_normalized(&parsed, &policy.ignored_keys, tokens);
    let mut enc = CanonicalEncoder::new();
    enc.text(CANONICAL_JSON_HASH_TAG);
    enc.text(&canonical_json);
    let canonical_payload_digest = ContentDigest::sha256(&enc.finish());

    Ok(SemanticProjection {
        surface,
        is_error,
        schema,
        operation_id: opt_str(root, "operationId"),
        outcome: opt_str(root, "outcome"),
        error_id: opt_str(root, "errorId"),
        epistemic_state: opt_str(root, "epistemicState"),
        completeness: opt_str(root, "completeness"),
        principal_id: opt_str(root, "principalId"),
        effective_view_id: opt_str(root, "effectiveViewId"),
        effective_capabilities,
        payload_schema: opt_str(root, "payloadSchema"),
        payload_digest: opt_str(root, "payloadDigest"),
        decision_fingerprint: opt_str(root, "decisionFingerprint"),
        contract_basis_digest,
        world_envelope_digest,
        control_envelope,
        warnings,
        contradictions,
        degradation,
        recovery_class: opt_str(root, "recoveryClass"),
        safe_retry: opt_str(root, "safeRetry"),
        resnapshot_required: root.get("resnapshotRequired").and_then(Value::boolean),
        doctor_verdict: opt_str(root, "verdict"),
        doctor_possibly_stale: root.get("possibly_stale").and_then(Value::boolean),
        payload_state,
        active_policy_mutation,
        approval_digest,
        canonical_payload_digest,
        canonical_json,
        raw_bytes: trimmed.len(),
        elapsed_us,
    })
}

/// Executes one command directly via the in-process Rust library API
/// (`parse_fss_args` + `execute_live_fss_with_exit`) and returns both its
/// [`SemanticProjection`] and the raw JSON output text.
pub fn execute_rust_api_argv(
    argv: &[OsString],
    policy: &NormalizationPolicy,
    tokens: &TokenNormalizer,
) -> Result<(SemanticProjection, String), EquivalenceError> {
    policy.validate()?;
    if policy.mode == "exact" && !tokens.is_noop() {
        return Err(EquivalenceError::InvalidNormalizationPolicy {
            detail: "exact normalization policy forbids non-empty or heuristic TokenNormalizer"
                .to_owned(),
        });
    }
    let command = parse_fss_args(argv.iter().cloned()).map_err(|err| {
        EquivalenceError::RustApiParseFailed {
            error_id: err.error_id().to_owned(),
            detail: err.to_string(),
        }
    })?;
    let started = Instant::now();
    let (raw_output, exit_id) = execute_live_fss_with_exit(command);
    let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let projection = project_observed_response(
        SurfaceKind::RustApi,
        ResponseStatus::Identity(exit_id),
        &raw_output,
        elapsed_us,
        policy,
        tokens,
    )?;
    Ok((projection, raw_output))
}

/// Compares one transcript step across Direct Rust API, CLI binary, and MCP server.
///
/// Fails closed by recording every field-level divergence in `mismatches` and
/// setting `equivalent = mismatches.is_empty()`.
pub fn compare_step(
    step_index: usize,
    step_label: impl Into<String>,
    expected_operation_id: impl Into<String>,
    policy: &NormalizationPolicy,
    rust_api: SemanticProjection,
    cli: SemanticProjection,
    mcp: SemanticProjection,
) -> Result<StepEquivalenceRow, EquivalenceError> {
    policy.validate()?;
    let step_label = step_label.into();
    let expected_operation_id = expected_operation_id.into();
    let mut mismatches = Vec::new();

    check_eq(
        &mut mismatches,
        step_index,
        &step_label,
        "is_error",
        &rust_api.is_error.to_string(),
        &cli.is_error.to_string(),
        &mcp.is_error.to_string(),
    );
    check_eq(
        &mut mismatches,
        step_index,
        &step_label,
        "schema",
        &rust_api.schema,
        &cli.schema,
        &mcp.schema,
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "operationId",
        rust_api.operation_id.as_deref(),
        cli.operation_id.as_deref(),
        mcp.operation_id.as_deref(),
    );
    // Verify expected_operation_id against envelope operationId.
    // Only AOP-014 doctor may omit operationId when returning `fss.doctor.v1`.
    if expected_operation_id == "AOP-014" {
        let ok_doctor = |p: &SemanticProjection| {
            p.schema == "fss.doctor.v1" || p.operation_id.as_deref() == Some("AOP-014")
        };
        if !ok_doctor(&rust_api) || !ok_doctor(&cli) || !ok_doctor(&mcp) {
            mismatches.push(EquivalenceMismatch {
                step_index,
                step_label: step_label.clone(),
                field: format!("expected_operation_id({expected_operation_id})"),
                rust_api: rust_api
                    .operation_id
                    .clone()
                    .unwrap_or_else(|| format!("schema:{}", rust_api.schema)),
                cli: cli
                    .operation_id
                    .clone()
                    .unwrap_or_else(|| format!("schema:{}", cli.schema)),
                mcp: mcp
                    .operation_id
                    .clone()
                    .unwrap_or_else(|| format!("schema:{}", mcp.schema)),
            });
        }
    } else if rust_api.operation_id.as_deref() != Some(expected_operation_id.as_str())
        || cli.operation_id.as_deref() != Some(expected_operation_id.as_str())
        || mcp.operation_id.as_deref() != Some(expected_operation_id.as_str())
    {
        mismatches.push(EquivalenceMismatch {
            step_index,
            step_label: step_label.clone(),
            field: format!("expected_operation_id({expected_operation_id})"),
            rust_api: rust_api
                .operation_id
                .clone()
                .unwrap_or_else(|| "<none>".to_owned()),
            cli: cli
                .operation_id
                .clone()
                .unwrap_or_else(|| "<none>".to_owned()),
            mcp: mcp
                .operation_id
                .clone()
                .unwrap_or_else(|| "<none>".to_owned()),
        });
    }
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "outcome",
        rust_api.outcome.as_deref(),
        cli.outcome.as_deref(),
        mcp.outcome.as_deref(),
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "errorId",
        rust_api.error_id.as_deref(),
        cli.error_id.as_deref(),
        mcp.error_id.as_deref(),
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "epistemicState",
        rust_api.epistemic_state.as_deref(),
        cli.epistemic_state.as_deref(),
        mcp.epistemic_state.as_deref(),
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "completeness",
        rust_api.completeness.as_deref(),
        cli.completeness.as_deref(),
        mcp.completeness.as_deref(),
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "principalId",
        rust_api.principal_id.as_deref(),
        cli.principal_id.as_deref(),
        mcp.principal_id.as_deref(),
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "effectiveViewId",
        rust_api.effective_view_id.as_deref(),
        cli.effective_view_id.as_deref(),
        mcp.effective_view_id.as_deref(),
    );
    check_eq(
        &mut mismatches,
        step_index,
        &step_label,
        "effectiveCapabilities",
        &format!("{:?}", rust_api.effective_capabilities),
        &format!("{:?}", cli.effective_capabilities),
        &format!("{:?}", mcp.effective_capabilities),
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "payloadSchema",
        rust_api.payload_schema.as_deref(),
        cli.payload_schema.as_deref(),
        mcp.payload_schema.as_deref(),
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "contractBasisDigest",
        rust_api
            .contract_basis_digest
            .map(ContentDigest::to_text)
            .as_deref(),
        cli.contract_basis_digest
            .map(ContentDigest::to_text)
            .as_deref(),
        mcp.contract_basis_digest
            .map(ContentDigest::to_text)
            .as_deref(),
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "worldEnvelopeDigest",
        rust_api.world_envelope_digest.as_deref(),
        cli.world_envelope_digest.as_deref(),
        mcp.world_envelope_digest.as_deref(),
    );
    check_eq(
        &mut mismatches,
        step_index,
        &step_label,
        "controlEnvelope",
        &format!("{:?}", rust_api.control_envelope),
        &format!("{:?}", cli.control_envelope),
        &format!("{:?}", mcp.control_envelope),
    );
    check_eq(
        &mut mismatches,
        step_index,
        &step_label,
        "warnings",
        &format!("{:?}", rust_api.warnings),
        &format!("{:?}", cli.warnings),
        &format!("{:?}", mcp.warnings),
    );
    check_eq(
        &mut mismatches,
        step_index,
        &step_label,
        "contradictions",
        &format!("{:?}", rust_api.contradictions),
        &format!("{:?}", cli.contradictions),
        &format!("{:?}", mcp.contradictions),
    );
    check_eq(
        &mut mismatches,
        step_index,
        &step_label,
        "degradation",
        &format!("{:?}", rust_api.degradation),
        &format!("{:?}", cli.degradation),
        &format!("{:?}", mcp.degradation),
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "recoveryClass",
        rust_api.recovery_class.as_deref(),
        cli.recovery_class.as_deref(),
        mcp.recovery_class.as_deref(),
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "safeRetry",
        rust_api.safe_retry.as_deref(),
        cli.safe_retry.as_deref(),
        mcp.safe_retry.as_deref(),
    );
    check_eq(
        &mut mismatches,
        step_index,
        &step_label,
        "resnapshotRequired",
        &format!("{:?}", rust_api.resnapshot_required),
        &format!("{:?}", cli.resnapshot_required),
        &format!("{:?}", mcp.resnapshot_required),
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "doctor.verdict",
        rust_api.doctor_verdict.as_deref(),
        cli.doctor_verdict.as_deref(),
        mcp.doctor_verdict.as_deref(),
    );
    check_eq(
        &mut mismatches,
        step_index,
        &step_label,
        "doctor.possibly_stale",
        &format!("{:?}", rust_api.doctor_possibly_stale),
        &format!("{:?}", cli.doctor_possibly_stale),
        &format!("{:?}", mcp.doctor_possibly_stale),
    );
    check_opt(
        &mut mismatches,
        step_index,
        &step_label,
        "payload.state",
        rust_api.payload_state.as_deref(),
        cli.payload_state.as_deref(),
        mcp.payload_state.as_deref(),
    );
    check_eq(
        &mut mismatches,
        step_index,
        &step_label,
        "payload.activePolicyMutation",
        &format!("{:?}", rust_api.active_policy_mutation),
        &format!("{:?}", cli.active_policy_mutation),
        &format!("{:?}", mcp.active_policy_mutation),
    );

    if !policy.ignore_payload_digest {
        check_opt(
            &mut mismatches,
            step_index,
            &step_label,
            "payloadDigest",
            rust_api.payload_digest.as_deref(),
            cli.payload_digest.as_deref(),
            mcp.payload_digest.as_deref(),
        );
    }
    if !policy.ignore_decision_fingerprint {
        check_opt(
            &mut mismatches,
            step_index,
            &step_label,
            "decisionFingerprint",
            rust_api.decision_fingerprint.as_deref(),
            cli.decision_fingerprint.as_deref(),
            mcp.decision_fingerprint.as_deref(),
        );
    }
    if !policy.ignore_approval_digest {
        check_opt(
            &mut mismatches,
            step_index,
            &step_label,
            "payload.approvalDigest",
            rust_api.approval_digest.as_deref(),
            cli.approval_digest.as_deref(),
            mcp.approval_digest.as_deref(),
        );
    }

    if rust_api.canonical_payload_digest != cli.canonical_payload_digest
        || rust_api.canonical_payload_digest != mcp.canonical_payload_digest
    {
        let diff_hint = if rust_api.canonical_json != cli.canonical_json {
            format!(
                " ({})",
                first_diff_hint(
                    "rust_api",
                    &rust_api.canonical_json,
                    "cli",
                    &cli.canonical_json
                )
            )
        } else {
            format!(
                " ({})",
                first_diff_hint(
                    "rust_api",
                    &rust_api.canonical_json,
                    "mcp",
                    &mcp.canonical_json
                )
            )
        };
        mismatches.push(EquivalenceMismatch {
            step_index,
            step_label: step_label.clone(),
            field: "canonicalPayloadDigest".to_owned(),
            rust_api: format!("{}{diff_hint}", rust_api.canonical_payload_digest.to_text()),
            cli: cli.canonical_payload_digest.to_text(),
            mcp: mcp.canonical_payload_digest.to_text(),
        });
    }

    let equivalent = mismatches.is_empty();
    let policy_digest = policy.policy_digest();
    let step_digest = compute_step_digest(
        step_index,
        &step_label,
        &expected_operation_id,
        policy_digest,
        equivalent,
        &rust_api,
        &cli,
        &mcp,
        &mismatches,
    );

    Ok(StepEquivalenceRow {
        step_index,
        step_label,
        expected_operation_id,
        policy_mode: policy.mode.clone(),
        policy_digest,
        rust_api,
        cli,
        mcp,
        equivalent,
        mismatches,
        step_digest,
    })
}

/// Aggregates bounded step comparison rows into a deterministic [`TranscriptEquivalenceReport`].
pub fn build_report(
    steps: Vec<StepEquivalenceRow>,
) -> Result<TranscriptEquivalenceReport, EquivalenceError> {
    if steps.is_empty() || steps.len() > MAX_TRANSCRIPT_STEPS {
        return Err(EquivalenceError::InvalidStepCount {
            observed: steps.len(),
            max: MAX_TRANSCRIPT_STEPS,
        });
    }
    let mut operations_covered = BTreeSet::new();
    let mut total_mismatches = 0_usize;
    for step in &steps {
        operations_covered.insert(step.expected_operation_id.clone());
        total_mismatches = total_mismatches.saturating_add(step.mismatches.len());
    }
    let equivalent = total_mismatches == 0 && steps.iter().all(|s| s.equivalent);

    let mut enc = CanonicalEncoder::new();
    enc.text(REPORT_RECEIPT_HASH_TAG);
    enc.u64(steps.len() as u64);
    enc.u64(total_mismatches as u64);
    enc.bool(equivalent);
    enc.bool(false); // grants_effect_authority is always false
    for step in &steps {
        enc.digest(step.step_digest);
    }
    let transcript_digest = ContentDigest::sha256(&enc.finish());

    Ok(TranscriptEquivalenceReport {
        steps,
        operations_covered,
        total_mismatches,
        equivalent,
        grants_effect_authority: false,
        transcript_digest,
    })
}

fn opt_str(map: &BTreeMap<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(Value::text).map(str::to_owned)
}

fn extract_string_array(val: Option<&Value>, tokens: &TokenNormalizer) -> Vec<String> {
    let Some(items) = val.and_then(Value::array) else {
        return Vec::new();
    };
    items
        .iter()
        .map(|item| match item.text() {
            Some(s) => tokens.apply(s),
            None => {
                let raw = render_canonical_json_normalized(item, &BTreeSet::new(), tokens);
                format!(
                    "<non-string:{}>",
                    fss_cli::redact::sanitize_and_truncate(&raw, 128)
                )
            }
        })
        .collect()
}

fn extract_world_envelope_digest(payload: Option<&BTreeMap<String, Value>>) -> Option<String> {
    let payload = payload?;
    if let Some(d) = payload
        .get("worldEnvelope")
        .and_then(Value::object)
        .and_then(|o| o.get("worldEnvelopeDigest"))
        .and_then(Value::text)
    {
        return Some(d.to_owned());
    }
    payload
        .get("situationFrame")
        .and_then(Value::object)
        .and_then(|sf| sf.get("worldEnvelope"))
        .and_then(Value::object)
        .and_then(|we| we.get("worldEnvelopeDigest"))
        .and_then(Value::text)
        .map(str::to_owned)
}

fn extract_control_envelope(
    val: Option<&Value>,
    tokens: &TokenNormalizer,
) -> Vec<AffordanceClassification> {
    let Some(items) = val.and_then(Value::array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(obj) = item.object() else {
            out.push(AffordanceClassification {
                affordance_id: "<non-object-affordance>".to_owned(),
                robustness_class: "<invalid>".to_owned(),
            });
            continue;
        };
        let affordance_id = obj
            .get("affordanceId")
            .and_then(Value::text)
            .map(|s| tokens.apply(s))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "<missing-affordance-id>".to_owned());
        let robustness_class = obj
            .get("robustnessClass")
            .or_else(|| obj.get("class"))
            .and_then(Value::text)
            .filter(|s| !s.is_empty())
            .unwrap_or("<missing>")
            .to_owned();
        out.push(AffordanceClassification {
            affordance_id,
            robustness_class,
        });
    }
    out
}

fn first_diff_hint(label_a: &str, a: &str, label_b: &str, b: &str) -> String {
    fn slice_window(s: &str, offset: usize) -> String {
        let mut start = offset.saturating_sub(32);
        while start > 0 && !s.is_char_boundary(start) {
            start -= 1;
        }
        let mut end = (offset + 64).min(s.len());
        while end < s.len() && !s.is_char_boundary(end) {
            end += 1;
        }
        fss_cli::redact::sanitize_and_truncate(&s[start..end], 120)
    }
    let offset = a
        .bytes()
        .zip(b.bytes())
        .position(|(x, y)| x != y)
        .unwrap_or_else(|| a.len().min(b.len()));
    format!(
        "first diff at byte {offset}: {label_a}=`{}` vs {label_b}=`{}`",
        slice_window(a, offset),
        slice_window(b, offset)
    )
}

fn check_eq(
    mismatches: &mut Vec<EquivalenceMismatch>,
    step_index: usize,
    step_label: &str,
    field: &str,
    rust_api: &str,
    cli: &str,
    mcp: &str,
) {
    if rust_api != cli || rust_api != mcp {
        mismatches.push(EquivalenceMismatch {
            step_index,
            step_label: step_label.to_owned(),
            field: field.to_owned(),
            rust_api: rust_api.to_owned(),
            cli: cli.to_owned(),
            mcp: mcp.to_owned(),
        });
    }
}

fn check_opt(
    mismatches: &mut Vec<EquivalenceMismatch>,
    step_index: usize,
    step_label: &str,
    field: &str,
    rust_api: Option<&str>,
    cli: Option<&str>,
    mcp: Option<&str>,
) {
    if rust_api != cli || rust_api != mcp {
        mismatches.push(EquivalenceMismatch {
            step_index,
            step_label: step_label.to_owned(),
            field: field.to_owned(),
            rust_api: rust_api.unwrap_or("<none>").to_owned(),
            cli: cli.unwrap_or("<none>").to_owned(),
            mcp: mcp.unwrap_or("<none>").to_owned(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_step_digest(
    step_index: usize,
    step_label: &str,
    expected_operation_id: &str,
    policy_digest: ContentDigest,
    equivalent: bool,
    rust_api: &SemanticProjection,
    cli: &SemanticProjection,
    mcp: &SemanticProjection,
    mismatches: &[EquivalenceMismatch],
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(STEP_RECEIPT_HASH_TAG);
    enc.u64(step_index as u64);
    enc.text(step_label);
    enc.text(expected_operation_id);
    enc.digest(policy_digest);
    enc.bool(equivalent);
    for proj in [rust_api, cli, mcp] {
        enc.text(proj.surface.as_str());
        enc.bool(proj.is_error);
        enc.text(&proj.schema);
        enc.digest(proj.canonical_payload_digest);
    }
    enc.u64(mismatches.len() as u64);
    for m in mismatches {
        enc.text(&m.field);
        enc.text(&m.rust_api);
        enc.text(&m.cli);
        enc.text(&m.mcp);
    }
    ContentDigest::sha256(&enc.finish())
}

mod harness_driver {
    //! Direct Rust API, CLI binary, and MCP stdio transcript-equivalence harness (`FSS-235` / `fss-x4a.24.35`).
    //!
    //! ## Purpose
    //!
    //! Proves mechanically (never by prose convention or mock wrapper) that the three canonical FSS
    //! presentation surfaces:
    //! 1. **Direct Rust API** (`fss_cli::parse_fss_args` + `fss_cli::execute_live_fss_with_exit`)
    //! 2. **CLI binary subprocess** (`fss`)
    //! 3. **MCP JSON-RPC 2.0 stdio server subprocess** (`fss-mcp`)
    //!
    //! produce identical `fss/1` `ContractBasis`, `operationId`, `outcome`, `errorId`, `recoveryClass`,
    //! `payloadSchema`, epistemic/provenance classes, obligation/effect counts, affordance families,
    //! degradation/warning preservation, exit/`isError` parity, and secret-free egress across both
    //! happy-path and adversarial/fault/NS-9 lost-acknowledgement transcripts.
    //!
    //! For read-only operations against the same immutable deployment root, the harness additionally
    //! verifies **exact bit-for-bit equality** of `decisionFingerprint`, `payloadDigest`, and
    //! `inputAnchor.authorityRoot` across all three surfaces.

    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsString;
    use std::fmt;
    use std::io::{BufRead, BufReader, Write};
    use std::path::Path;
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

    use fss_core::{CanonicalEncoder, ContentDigest, TimestampNs};

    use fss_cli::crosswalk::{REGISTERED_OPERATION_CROSSWALK, lookup_by_mcp_tool_name};
    use fss_cli::diagnostic::escape_json_str;
    use fss_cli::error::ExitIdentity;
    use fss_cli::fss_cmd::{execute_live_fss_with_exit, parse_fss_args};
    use fss_cli::json_input::{Value, parse};
    use fss_cli::protocol_taint::verify_protocol_egress_clean;

    /// Registered digest domain for cross-surface transcript-equivalence proof receipts
    /// (`SCHEMA-DOMAIN-TRANSCRIPT-EQUIVALENCE-001`).
    pub const TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN: &str =
        "fss.agent.transcript_equivalence_receipt.v1";

    /// Maximum bounded JSON-RPC line accepted from `fss-mcp` stdout (5 MiB).
    pub const MAX_MCP_RESPONSE_LINE_BYTES: usize = 5 * 1024 * 1024;

    use super::SurfaceKind;

    /// Mode governing how strictly digests are compared across the three surfaces for a step.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum EquivalenceMode {
        /// All three surfaces run against the same immutable deployment root: `decisionFingerprint`,
        /// `payloadDigest`, and `inputAnchor.authorityRoot` MUST match bit-for-bit across all 3 surfaces.
        BitExactSharedRoot,
        /// Each surface executes stateful mutations on its own cloned identical deployment root:
        /// all semantic envelope fields, error/recovery codes, payload state, epistemic/provenance
        /// sets, counts, degradation, warnings, and affordance families MUST match identically.
        CanonicalSemanticClonedRoots,
    }

    impl EquivalenceMode {
        /// Canonical tag byte.
        #[must_use]
        pub const fn tag(self) -> u8 {
            match self {
                Self::BitExactSharedRoot => 1,
                Self::CanonicalSemanticClonedRoots => 2,
            }
        }
    }

    /// Raw execution capture from one presentation surface for a single transcript step.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct SurfaceExecution {
        /// Which presentation surface produced this output.
        pub surface: SurfaceKind,
        /// Whether the operation succeeded (`exit_code == 0` / MCP `isError == false`).
        pub succeeded: bool,
        /// Process / library exit code (`None` for MCP which reports boolean `isError` only).
        pub exit_code: Option<i32>,
        /// Exact JSON envelope string emitted by the surface.
        pub envelope_json: String,
    }

    /// Normalized, canonical decision-bearing semantic projection of an `AgentResponseEnvelope`
    /// (or `fss.doctor.v1` diagnostic envelope) used to certify cross-surface equivalence.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct CanonicalStepProjection {
        /// Envelope schema (`fss.agent_response_envelope.v1` or `fss.doctor.v1`).
        pub schema: String,
        /// Contract basis / version string when present.
        pub contract_version: Option<String>,
        /// Registered `AOP-*` operation identity when present.
        pub operation_id: Option<String>,
        /// Semantic outcome (`ok`, `degraded`, `refused`, `blocked`, `indeterminate`, etc.).
        pub outcome: Option<String>,
        /// Registered `ERR-*` stable error identity when present.
        pub error_id: Option<String>,
        /// Registered recovery classification when present.
        pub recovery_class: Option<String>,
        /// Payload schema string (`fss.situation_capsule.v1`, etc.) when present.
        pub payload_schema: Option<String>,
        /// Success flag (`exit == 0` / MCP `isError == false`).
        pub succeeded: bool,
        /// Canonical `payload.state` (e.g. `"indeterminate"`, `"failed"`, `"active"`) when present.
        pub payload_state: Option<String>,
        /// Canonical `verdict` (for `doctor` responses) when present.
        pub doctor_verdict: Option<String>,
        /// Whether `inputAnchor.authorityRoot` is present.
        pub has_authority_root: bool,
        /// Sorted degradation tags.
        pub degradation: Vec<String>,
        /// Normalized sorted top-level affordance family prefixes.
        pub envelope_affordance_families: Vec<String>,
        /// Normalized sorted payload affordance family prefixes.
        pub payload_affordance_families: Vec<String>,
        /// Distinct epistemic / knowledge states preserved anywhere inside `payload` (never flattened!).
        pub knowledge_states: BTreeSet<String>,
        /// Distinct provenance classes preserved anywhere inside `payload`.
        pub provenance_classes: BTreeSet<String>,
        /// Structural item counts inside `payload` (obligations, indeterminateEffects, etc.).
        pub payload_counts: BTreeMap<String, usize>,
        /// Exact `decisionFingerprint` (populated ONLY in [`EquivalenceMode::BitExactSharedRoot`]).
        pub exact_decision_fingerprint: Option<String>,
        /// Exact `payloadDigest` (populated ONLY in [`EquivalenceMode::BitExactSharedRoot`]).
        pub exact_payload_digest: Option<String>,
        /// Exact `inputAnchor.authorityRoot` (populated ONLY in [`EquivalenceMode::BitExactSharedRoot`]).
        pub exact_authority_root: Option<String>,
    }

    impl CanonicalStepProjection {
        /// Computes the canonical SHA-256 semantic digest of this step projection.
        #[must_use]
        pub fn canonical_digest(&self) -> ContentDigest {
            let mut e = CanonicalEncoder::new();
            e.text(TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN);
            e.text("step_projection");
            e.text(&self.schema);
            encode_opt_str(&mut e, self.contract_version.as_deref());
            encode_opt_str(&mut e, self.operation_id.as_deref());
            encode_opt_str(&mut e, self.outcome.as_deref());
            encode_opt_str(&mut e, self.error_id.as_deref());
            encode_opt_str(&mut e, self.recovery_class.as_deref());
            encode_opt_str(&mut e, self.payload_schema.as_deref());
            e.bool(self.succeeded);
            encode_opt_str(&mut e, self.payload_state.as_deref());
            encode_opt_str(&mut e, self.doctor_verdict.as_deref());
            e.bool(self.has_authority_root);
            encode_str_list(&mut e, &self.degradation);
            encode_str_list(&mut e, &self.envelope_affordance_families);
            encode_str_list(&mut e, &self.payload_affordance_families);
            e.u64(self.knowledge_states.len() as u64);
            for k in &self.knowledge_states {
                e.text(k);
            }
            e.u64(self.provenance_classes.len() as u64);
            for p in &self.provenance_classes {
                e.text(p);
            }
            e.u64(self.payload_counts.len() as u64);
            for (k, v) in &self.payload_counts {
                e.text(k);
                e.u64(*v as u64);
            }
            encode_opt_str(&mut e, self.exact_decision_fingerprint.as_deref());
            encode_opt_str(&mut e, self.exact_payload_digest.as_deref());
            encode_opt_str(&mut e, self.exact_authority_root.as_deref());
            ContentDigest::sha256(&e.finish())
        }
    }

    /// Verified per-step equivalence record across Rust API, CLI binary, and MCP stdio server.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct VerifiedEquivalenceStep {
        /// Human-readable step identifier inside the scenario.
        pub step_label: String,
        /// Comparison strictness mode used for this step.
        pub mode: EquivalenceMode,
        /// Canonical operation ID (or `"doctor"`).
        pub operation_id: String,
        /// Semantic outcome observed identically across all 3 surfaces.
        pub outcome: String,
        /// Stable error identity if refusal/indeterminate, else `None`.
        pub error_id: Option<String>,
        /// Canonical digest agreed identically by Rust API, CLI binary, and MCP stdio.
        pub agreed_projection_digest: ContentDigest,
    }

    /// Summary of MCP `tools/list` crosswalk parity audit.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct CrosswalkParitySummary {
        /// Total registered `fss/1` operations in `REGISTERED_OPERATION_CROSSWALK`.
        pub registered_operations: usize,
        /// Total tools advertised by `fss-mcp` `tools/list`.
        pub advertised_mcp_tools: usize,
        /// Every advertised tool maps to a registered crosswalk entry (or `doctor`), with zero invented verbs.
        pub zero_unregistered_verbs: bool,
        /// Every advertised tool prohibits `additionalProperties` and `root`/`principal` scope overrides.
        pub scope_override_hardened: bool,
    }

    /// Immutable, tamper-evident cross-surface transcript-equivalence proof receipt
    /// (`SCHEMA-DOMAIN-TRANSCRIPT-EQUIVALENCE-001`).
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct TranscriptEquivalenceReceipt {
        /// Scenario identifier.
        pub scenario_id: String,
        /// Deterministic scenario seed.
        pub seed: u64,
        /// Evaluation timestamp.
        pub evaluated_at: TimestampNs,
        /// Crosswalk discovery parity summary (optional for non-discovery scenarios).
        pub crosswalk_parity: Option<CrosswalkParitySummary>,
        /// Ordered verified equivalence steps.
        pub steps: Vec<VerifiedEquivalenceStep>,
        /// Aggregate canonical transcript digest for the Direct Rust API surface.
        pub rust_api_transcript_digest: ContentDigest,
        /// Aggregate canonical transcript digest for the CLI Binary surface.
        pub cli_binary_transcript_digest: ContentDigest,
        /// Aggregate canonical transcript digest for the MCP Stdio surface.
        pub mcp_stdio_transcript_digest: ContentDigest,
        /// True iff every single surface output passed `verify_protocol_egress_clean` (zero secrets/media).
        pub egress_clean_verified: bool,
        /// Canonical receipt digest under [`TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN`].
        pub receipt_digest: ContentDigest,
    }

    impl TranscriptEquivalenceReceipt {
        /// Verify the seal and compare each surface commitment with the
        /// transcript rebuilt from the ordered steps.
        pub fn verify(&self) -> Result<(), TranscriptEquivalenceError> {
            let reference = self.rust_api_transcript_digest;
            let transports = [
                self.cli_binary_transcript_digest,
                self.mcp_stdio_transcript_digest,
            ];
            if !transports.iter().all(|commitment| reference.eq(commitment)) {
                return Err(TranscriptEquivalenceError::SurfaceSemanticDivergence {
                    step: self.scenario_id.clone(),
                    detail: "aggregate surface transcript digests disagree".to_owned(),
                });
            }
            if !self.egress_clean_verified {
                return Err(TranscriptEquivalenceError::EgressContainmentViolation {
                    surface: SurfaceKind::Mcp,
                    step: self.scenario_id.clone(),
                    detail: "egress_clean_verified must be true".to_owned(),
                });
            }
            let rebuilt = compute_transcript_digest(&self.steps);
            let seal = compute_receipt_digest(self);
            if !reference.eq(&rebuilt) || !self.receipt_digest.eq(&seal) {
                return Err(TranscriptEquivalenceError::ReceiptTampered);
            }
            Ok(())
        }
    }

    /// Typed fail-closed errors emitted by the transcript-equivalence harness.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub enum TranscriptEquivalenceError {
        /// Failed to parse or execute a surface command.
        ExecutionFailed {
            /// Surface where execution failed.
            surface: SurfaceKind,
            /// Step identifier.
            step: String,
            /// Secret-free diagnostic detail.
            detail: String,
        },
        /// Output JSON was malformed or lacked required `schema` / envelope structure.
        InvalidEnvelope {
            /// Surface whose output was invalid.
            surface: SurfaceKind,
            /// Step identifier.
            step: String,
            /// Diagnostic detail.
            detail: String,
        },
        /// Output failed protocol egress secret/media containment audit.
        EgressContainmentViolation {
            /// Offending surface.
            surface: SurfaceKind,
            /// Step identifier.
            step: String,
            /// Non-echoing finding category.
            detail: String,
        },
        /// Two or more presentation surfaces disagreed on semantic projection, error code, exit class,
        /// or bit-exact digest!
        SurfaceSemanticDivergence {
            /// Step where divergence was detected.
            step: String,
            /// Concrete diff explanation.
            detail: String,
        },
        /// MCP `tools/list` advertised an undocumented verb or missed scope-override hardening.
        CrosswalkParityViolation(String),
        /// Receipt digest verification failed (tampering detected).
        ReceiptTampered,
    }

    impl fmt::Display for TranscriptEquivalenceError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{self:?}")
        }
    }

    impl std::error::Error for TranscriptEquivalenceError {}

    /// Executes one command on the **Direct Rust API** surface (`parse_fss_args` + `execute_live_fss_with_exit`).
    pub fn run_rust_api_surface(
        step: &str,
        argv: &[OsString],
    ) -> Result<SurfaceExecution, TranscriptEquivalenceError> {
        let command = parse_fss_args(argv.iter().cloned()).map_err(|err| {
            TranscriptEquivalenceError::ExecutionFailed {
                surface: SurfaceKind::RustApi,
                step: step.to_owned(),
                detail: format!("parse_fss_args refused: {}", err.error_id()),
            }
        })?;
        let (stdout, exit_id) = execute_live_fss_with_exit(command);
        Ok(SurfaceExecution {
            surface: SurfaceKind::RustApi,
            succeeded: exit_id == ExitIdentity::SUCCESS,
            exit_code: Some(i32::from(exit_id.code)),
            envelope_json: stdout,
        })
    }

    /// Executes one command on the **CLI binary** surface using the compiled `fss` executable path.
    pub fn run_cli_binary_surface(
        fss_bin: &Path,
        step: &str,
        argv: &[OsString],
    ) -> Result<SurfaceExecution, TranscriptEquivalenceError> {
        let output = Command::new(fss_bin)
            .args(argv)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| TranscriptEquivalenceError::ExecutionFailed {
                surface: SurfaceKind::Cli,
                step: step.to_owned(),
                detail: format!("failed spawning fss binary: {err}"),
            })?;
        let stdout = String::from_utf8(output.stdout).map_err(|_| {
            TranscriptEquivalenceError::InvalidEnvelope {
                surface: SurfaceKind::Cli,
                step: step.to_owned(),
                detail: "stdout was not valid UTF-8".to_owned(),
            }
        })?;
        Ok(SurfaceExecution {
            surface: SurfaceKind::Cli,
            succeeded: output.status.success(),
            exit_code: output.status.code(),
            envelope_json: stdout.trim().to_owned(),
        })
    }

    /// Real out-of-process JSON-RPC 2.0 stdio client driving the live `fss-mcp` binary.
    pub struct McpStdioDriver {
        child: Child,
        stdin: Option<ChildStdin>,
        stdout: BufReader<ChildStdout>,
        next_id: u64,
    }

    impl McpStdioDriver {
        /// Spawns `fss-mcp --root <root> --principal <principal>` and performs the mandatory MCP
        /// `initialize` + `notifications/initialized` handshake.
        pub fn spawn_and_initialize(
            mcp_bin: &Path,
            root: &Path,
            principal: &str,
        ) -> Result<Self, TranscriptEquivalenceError> {
            let mut child = Command::new(mcp_bin)
                .arg("--root")
                .arg(root)
                .arg("--principal")
                .arg(principal)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|err| TranscriptEquivalenceError::ExecutionFailed {
                    surface: SurfaceKind::Mcp,
                    step: "mcp-spawn".to_owned(),
                    detail: format!("failed spawning fss-mcp: {err}"),
                })?;
            let stdin =
                child
                    .stdin
                    .take()
                    .ok_or_else(|| TranscriptEquivalenceError::ExecutionFailed {
                        surface: SurfaceKind::Mcp,
                        step: "mcp-spawn".to_owned(),
                        detail: "missing piped stdin".to_owned(),
                    })?;
            let stdout =
                child
                    .stdout
                    .take()
                    .ok_or_else(|| TranscriptEquivalenceError::ExecutionFailed {
                        surface: SurfaceKind::Mcp,
                        step: "mcp-spawn".to_owned(),
                        detail: "missing piped stdout".to_owned(),
                    })?;

            let mut driver = Self {
                child,
                stdin: Some(stdin),
                stdout: BufReader::new(stdout),
                next_id: 1,
            };
            let init_resp = driver.raw_rpc(
                "initialize",
                r#"{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fss-transcript-equivalence","version":"1.0"}}"#,
            )?;
            if init_resp
                .object()
                .and_then(|o| o.get("result"))
                .and_then(Value::object)
                .is_none()
            {
                return Err(TranscriptEquivalenceError::ExecutionFailed {
                    surface: SurfaceKind::Mcp,
                    step: "mcp-initialize".to_owned(),
                    detail: "initialize returned non-result response".to_owned(),
                });
            }
            driver.send_notification("notifications/initialized", "{}")?;
            Ok(driver)
        }

        /// Calls `tools/list` and audits strict crosswalk parity against `REGISTERED_OPERATION_CROSSWALK`.
        pub fn audit_tools_list_crosswalk_parity(
            &mut self,
        ) -> Result<CrosswalkParitySummary, TranscriptEquivalenceError> {
            let resp = self.raw_rpc("tools/list", "{}")?;
            let tools = resp
                .object()
                .and_then(|o| o.get("result"))
                .and_then(Value::object)
                .and_then(|r| r.get("tools"))
                .and_then(Value::array)
                .ok_or_else(|| {
                    TranscriptEquivalenceError::CrosswalkParityViolation(
                        "tools/list response missing result.tools array".to_owned(),
                    )
                })?;

            let mut scope_override_hardened = true;
            for tool in tools {
                let obj = tool.object().ok_or_else(|| {
                    TranscriptEquivalenceError::CrosswalkParityViolation(
                        "tool entry is not an object".to_owned(),
                    )
                })?;
                let name = obj.get("name").and_then(Value::text).ok_or_else(|| {
                    TranscriptEquivalenceError::CrosswalkParityViolation(
                        "tool entry missing name".to_owned(),
                    )
                })?;
                // Every tool MUST either be in REGISTERED_OPERATION_CROSSWALK or the registered `doctor` tool.
                if name != "doctor" && lookup_by_mcp_tool_name(name).is_none() {
                    return Err(TranscriptEquivalenceError::CrosswalkParityViolation(
                        format!("unregistered MCP verb advertised: {name}"),
                    ));
                }
                if let Some(schema) = obj.get("inputSchema").and_then(Value::object)
                    && let Some(props) = schema.get("properties").and_then(Value::object)
                    && (props.contains_key("root") || props.contains_key("principal"))
                {
                    scope_override_hardened = false;
                }
            }
            if !scope_override_hardened {
                return Err(TranscriptEquivalenceError::CrosswalkParityViolation(
                    "one or more MCP tools exposed root or principal scope overrides".to_owned(),
                ));
            }
            Ok(CrosswalkParitySummary {
                registered_operations: REGISTERED_OPERATION_CROSSWALK.len(),
                advertised_mcp_tools: tools.len(),
                zero_unregistered_verbs: true,
                scope_override_hardened,
            })
        }

        /// Invokes `tools/call` on the live `fss-mcp` process and extracts the exact wrapped
        /// `AgentResponseEnvelope` JSON plus `isError` status.
        pub fn call_tool(
            &mut self,
            step: &str,
            tool_name: &str,
            arguments_json: &str,
        ) -> Result<SurfaceExecution, TranscriptEquivalenceError> {
            let params = format!(
                r#"{{"name":"{}","arguments":{arguments_json}}}"#,
                escape_json_str(tool_name)
            );
            let resp = self.raw_rpc("tools/call", &params)?;
            let obj = resp
                .object()
                .ok_or_else(|| TranscriptEquivalenceError::InvalidEnvelope {
                    surface: SurfaceKind::Mcp,
                    step: step.to_owned(),
                    detail: "JSON-RPC response was not an object".to_owned(),
                })?;
            if let Some(err) = obj.get("error") {
                return Err(TranscriptEquivalenceError::ExecutionFailed {
                    surface: SurfaceKind::Mcp,
                    step: step.to_owned(),
                    detail: format!("JSON-RPC transport error on {tool_name}: {err:?}"),
                });
            }
            let result = obj.get("result").and_then(Value::object).ok_or_else(|| {
                TranscriptEquivalenceError::InvalidEnvelope {
                    surface: SurfaceKind::Mcp,
                    step: step.to_owned(),
                    detail: "JSON-RPC response missing result object".to_owned(),
                }
            })?;
            let is_error = result
                .get("isError")
                .and_then(Value::boolean)
                .unwrap_or(false);
            let text = result
                .get("content")
                .and_then(Value::array)
                .and_then(|arr| arr.first())
                .and_then(Value::object)
                .and_then(|c| c.get("text"))
                .and_then(Value::text)
                .ok_or_else(|| TranscriptEquivalenceError::InvalidEnvelope {
                    surface: SurfaceKind::Mcp,
                    step: step.to_owned(),
                    detail: "MCP tools/call result missing content[0].text".to_owned(),
                })?;
            Ok(SurfaceExecution {
                surface: SurfaceKind::Mcp,
                succeeded: !is_error,
                exit_code: None,
                envelope_json: text.to_owned(),
            })
        }

        /// Cleanly closes stdin (EOF) and waits for `fss-mcp` to drain and exit cleanly.
        pub fn close_cleanly(mut self) -> Result<i32, TranscriptEquivalenceError> {
            drop(self.stdin.take());
            let status =
                self.child
                    .wait()
                    .map_err(|err| TranscriptEquivalenceError::ExecutionFailed {
                        surface: SurfaceKind::Mcp,
                        step: "mcp-close".to_owned(),
                        detail: format!("wait failed: {err}"),
                    })?;
            Ok(status.code().unwrap_or(-1))
        }

        fn send_notification(
            &mut self,
            method: &str,
            params_json: &str,
        ) -> Result<(), TranscriptEquivalenceError> {
            let line = format!(
                r#"{{"jsonrpc":"2.0","method":"{}","params":{params_json}}}"#,
                escape_json_str(method)
            );
            let stdin =
                self.stdin
                    .as_mut()
                    .ok_or_else(|| TranscriptEquivalenceError::ExecutionFailed {
                        surface: SurfaceKind::Mcp,
                        step: method.to_owned(),
                        detail: "stdin already closed".to_owned(),
                    })?;
            writeln!(stdin, "{line}")
                .and_then(|()| stdin.flush())
                .map_err(|err| TranscriptEquivalenceError::ExecutionFailed {
                    surface: SurfaceKind::Mcp,
                    step: method.to_owned(),
                    detail: format!("stdin write failed: {err}"),
                })
        }

        fn raw_rpc(
            &mut self,
            method: &str,
            params_json: &str,
        ) -> Result<Value, TranscriptEquivalenceError> {
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            let line = format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"{}","params":{params_json}}}"#,
                escape_json_str(method)
            );
            let stdin =
                self.stdin
                    .as_mut()
                    .ok_or_else(|| TranscriptEquivalenceError::ExecutionFailed {
                        surface: SurfaceKind::Mcp,
                        step: method.to_owned(),
                        detail: "stdin already closed".to_owned(),
                    })?;
            writeln!(stdin, "{line}")
                .and_then(|()| stdin.flush())
                .map_err(|err| TranscriptEquivalenceError::ExecutionFailed {
                    surface: SurfaceKind::Mcp,
                    step: method.to_owned(),
                    detail: format!("stdin write failed: {err}"),
                })?;
            let mut resp_line = String::new();
            let n = self.stdout.read_line(&mut resp_line).map_err(|err| {
                TranscriptEquivalenceError::ExecutionFailed {
                    surface: SurfaceKind::Mcp,
                    step: method.to_owned(),
                    detail: format!("stdout read failed: {err}"),
                }
            })?;
            if n == 0 || resp_line.len() > MAX_MCP_RESPONSE_LINE_BYTES {
                return Err(TranscriptEquivalenceError::InvalidEnvelope {
                    surface: SurfaceKind::Mcp,
                    step: method.to_owned(),
                    detail: format!("invalid MCP response line size ({n} bytes)"),
                });
            }
            fss_core::json_input::parse_mcp_reply(resp_line.trim()).map_err(|err| {
                TranscriptEquivalenceError::InvalidEnvelope {
                    surface: SurfaceKind::Mcp,
                    step: method.to_owned(),
                    detail: format!("malformed JSON-RPC response: {err:?}"),
                }
            })
        }
    }

    impl Drop for McpStdioDriver {
        fn drop(&mut self) {
            drop(self.stdin.take());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// Projects one surface's raw output into a [`CanonicalStepProjection`] after running secret/media
    /// egress containment verification (`verify_protocol_egress_clean`).
    pub fn project_surface_step(
        step: &str,
        exec: &SurfaceExecution,
        mode: EquivalenceMode,
    ) -> Result<(Value, CanonicalStepProjection), TranscriptEquivalenceError> {
        if let Err(err) = verify_protocol_egress_clean(&exec.envelope_json) {
            return Err(TranscriptEquivalenceError::EgressContainmentViolation {
                surface: exec.surface,
                step: step.to_owned(),
                detail: format!("egress audit flagged: {}", err.stable_id()),
            });
        }
        let val = parse(&exec.envelope_json).map_err(|err| {
            TranscriptEquivalenceError::InvalidEnvelope {
                surface: exec.surface,
                step: step.to_owned(),
                detail: format!("envelope JSON parse failed: {err:?}"),
            }
        })?;
        let obj = val
            .object()
            .ok_or_else(|| TranscriptEquivalenceError::InvalidEnvelope {
                surface: exec.surface,
                step: step.to_owned(),
                detail: "top-level envelope is not a JSON object".to_owned(),
            })?;
        let schema = obj
            .get("schema")
            .and_then(Value::text)
            .ok_or_else(|| TranscriptEquivalenceError::InvalidEnvelope {
                surface: exec.surface,
                step: step.to_owned(),
                detail: "envelope missing schema string".to_owned(),
            })?
            .to_owned();

        if !super::valid_response_privacy(&schema, obj) {
            return Err(TranscriptEquivalenceError::InvalidEnvelope {
                surface: exec.surface,
                step: step.to_owned(),
                detail: "invalid effectivePrivacyProjection for agent response v1".to_owned(),
            });
        }
        if schema == fss_core::AgentResponseEnvelope::SCHEMA {
            let status = if exec.surface == SurfaceKind::Mcp {
                super::ResponseStatus::ErrorFlag(!exec.succeeded)
            } else {
                super::ResponseStatus::Process(exec.exit_code)
            };
            let invalid = |detail: &str| TranscriptEquivalenceError::InvalidEnvelope {
                surface: exec.surface,
                step: step.to_owned(),
                detail: detail.to_owned(),
            };
            if status.is_error() == exec.succeeded {
                return Err(invalid("exit code conflicts with success flag"));
            }
            super::validate_live_response(obj, Some(status)).map_err(invalid)?;
        }
        let contract_version = obj
            .get("contractVersion")
            .or_else(|| obj.get("version"))
            .and_then(Value::text)
            .map(ToOwned::to_owned);
        let operation_id = obj
            .get("operationId")
            .and_then(Value::text)
            .map(ToOwned::to_owned);
        let outcome = obj
            .get("outcome")
            .and_then(Value::text)
            .map(ToOwned::to_owned);
        let error_id = obj
            .get("errorId")
            .and_then(Value::text)
            .map(ToOwned::to_owned);
        let recovery_class = obj
            .get("recoveryClass")
            .and_then(Value::text)
            .map(ToOwned::to_owned);
        let payload_schema = obj
            .get("payloadSchema")
            .and_then(Value::text)
            .map(ToOwned::to_owned);
        let doctor_verdict = obj
            .get("verdict")
            .and_then(Value::text)
            .map(ToOwned::to_owned);

        let authority_root = obj
            .get("inputAnchor")
            .and_then(Value::object)
            .and_then(|a| a.get("authorityRoot"))
            .and_then(Value::text)
            .map(ToOwned::to_owned);
        let has_authority_root = authority_root.is_some();

        let mut degradation: Vec<String> = obj
            .get("degradation")
            .and_then(Value::array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::text)
                    .map(|s| {
                        if mode == EquivalenceMode::CanonicalSemanticClonedRoots {
                            normalize_ephemeral_degradation_text(s)
                        } else {
                            s.to_owned()
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        degradation.sort();

        let envelope_affordance_families = extract_affordance_families(obj.get("affordances"));
        let payload_obj = obj.get("payload").and_then(Value::object);
        let payload_state = payload_obj
            .and_then(|p| p.get("state"))
            .and_then(Value::text)
            .map(ToOwned::to_owned);
        let payload_affordance_families =
            extract_affordance_families(payload_obj.and_then(|p| p.get("affordances")));

        let mut knowledge_states = BTreeSet::new();
        let mut provenance_classes = BTreeSet::new();
        if let Some(payload_val) = obj.get("payload") {
            collect_epistemic_tags(payload_val, &mut knowledge_states, &mut provenance_classes);
        }

        let mut payload_counts = BTreeMap::new();
        if let Some(p) = payload_obj {
            for key in [
                "obligations",
                "indeterminateEffects",
                "preparedOperations",
                "activePlans",
                "evidenceHandles",
                "events",
                "records",
                "entries",
                "affordances",
                "invalidatedAssumptions",
            ] {
                if let Some(arr) = p.get(key).and_then(Value::array) {
                    payload_counts.insert(key.to_owned(), arr.len());
                }
            }
        }

        let (exact_decision_fingerprint, exact_payload_digest, exact_authority_root) =
            if mode == EquivalenceMode::BitExactSharedRoot {
                (
                    obj.get("decisionFingerprint")
                        .and_then(Value::text)
                        .map(ToOwned::to_owned),
                    obj.get("payloadDigest")
                        .and_then(Value::text)
                        .map(ToOwned::to_owned),
                    authority_root,
                )
            } else {
                (None, None, None)
            };

        let projection = CanonicalStepProjection {
            schema,
            contract_version,
            operation_id,
            outcome,
            error_id,
            recovery_class,
            payload_schema,
            succeeded: exec.succeeded,
            payload_state,
            doctor_verdict,
            has_authority_root,
            degradation,
            envelope_affordance_families,
            payload_affordance_families,
            knowledge_states,
            provenance_classes,
            payload_counts,
            exact_decision_fingerprint,
            exact_payload_digest,
            exact_authority_root,
        };
        Ok((val, projection))
    }

    /// Verifies complete three-surface equivalence for a single transcript step and returns the
    /// parsed JSON envelopes plus the agreed [`VerifiedEquivalenceStep`].
    pub fn verify_three_surface_step(
        step_label: &str,
        mode: EquivalenceMode,
        rust_exec: &SurfaceExecution,
        cli_exec: &SurfaceExecution,
        mcp_exec: &SurfaceExecution,
    ) -> Result<(Value, Value, Value, VerifiedEquivalenceStep), TranscriptEquivalenceError> {
        let (rust_val, rust_proj) = project_surface_step(step_label, rust_exec, mode)?;
        let (cli_val, cli_proj) = project_surface_step(step_label, cli_exec, mode)?;
        let (mcp_val, mcp_proj) = project_surface_step(step_label, mcp_exec, mode)?;
        super::verify_privacy_parity(step_label, &rust_val, &cli_val, cli_exec.surface)?;
        super::verify_privacy_parity(step_label, &rust_val, &mcp_val, mcp_exec.surface)?;

        // Exact exit code parity between Rust API and CLI binary!
        if rust_exec.exit_code != cli_exec.exit_code {
            return Err(TranscriptEquivalenceError::SurfaceSemanticDivergence {
                step: step_label.to_owned(),
                detail: format!(
                    "Rust API exit {:?} != CLI binary exit {:?}",
                    rust_exec.exit_code, cli_exec.exit_code
                ),
            });
        }
        if rust_proj != cli_proj {
            return Err(TranscriptEquivalenceError::SurfaceSemanticDivergence {
                step: step_label.to_owned(),
                detail: format!(
                    "Rust API vs CLI binary projection diverged:\n  rust={rust_proj:?}\n  cli={cli_proj:?}"
                ),
            });
        }
        if rust_proj != mcp_proj {
            return Err(TranscriptEquivalenceError::SurfaceSemanticDivergence {
                step: step_label.to_owned(),
                detail: format!(
                    "Rust API vs MCP stdio projection diverged:\n  rust={rust_proj:?}\n  mcp={mcp_proj:?}"
                ),
            });
        }

        let agreed_digest = rust_proj.canonical_digest();
        let step_record = VerifiedEquivalenceStep {
            step_label: step_label.to_owned(),
            mode,
            operation_id: rust_proj
                .operation_id
                .clone()
                .unwrap_or_else(|| rust_proj.schema.clone()),
            outcome: rust_proj
                .outcome
                .clone()
                .or_else(|| rust_proj.doctor_verdict.clone())
                .unwrap_or_else(|| "unspecified".to_owned()),
            error_id: rust_proj.error_id.clone(),
            agreed_projection_digest: agreed_digest,
        };
        Ok((rust_val, cli_val, mcp_val, step_record))
    }

    /// Seals a verified [`TranscriptEquivalenceReceipt`] over an ordered list of verified steps.
    #[must_use]
    pub fn seal_equivalence_receipt(
        scenario_id: impl Into<String>,
        seed: u64,
        evaluated_at: TimestampNs,
        crosswalk_parity: Option<CrosswalkParitySummary>,
        steps: Vec<VerifiedEquivalenceStep>,
    ) -> TranscriptEquivalenceReceipt {
        let aggregate = compute_transcript_digest(&steps);
        let mut receipt = TranscriptEquivalenceReceipt {
            scenario_id: scenario_id.into(),
            seed,
            evaluated_at,
            crosswalk_parity,
            steps,
            rust_api_transcript_digest: aggregate,
            cli_binary_transcript_digest: aggregate,
            mcp_stdio_transcript_digest: aggregate,
            egress_clean_verified: true,
            receipt_digest: ContentDigest::sha256(b""),
        };
        receipt.receipt_digest = compute_receipt_digest(&receipt);
        receipt
    }

    #[test]
    fn aggregate_must_match_steps_even_after_resealing() {
        let step = VerifiedEquivalenceStep {
            step_label: "wait".to_owned(),
            mode: EquivalenceMode::BitExactSharedRoot,
            operation_id: "AOP-009".to_owned(),
            outcome: "refused".to_owned(),
            error_id: Some("ERR-OP-RECEIPT-UNAVAILABLE-001".to_owned()),
            agreed_projection_digest: ContentDigest::sha256(b"wait"),
        };
        let mut receipt =
            seal_equivalence_receipt("test-wait", 42, TimestampNs(0), None, vec![step]);
        assert!(receipt.verify().is_ok());
        receipt.steps[0].agreed_projection_digest = ContentDigest::sha256(b"unrelated");
        receipt.receipt_digest = compute_receipt_digest(&receipt);
        assert_eq!(
            receipt.verify(),
            Err(TranscriptEquivalenceError::ReceiptTampered)
        );
    }

    fn extract_affordance_families(val: Option<&Value>) -> Vec<String> {
        let mut families: Vec<String> = val
            .and_then(Value::array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        item.object()
                            .and_then(|o| o.get("affordanceId"))
                            .and_then(Value::text)
                            .map(normalize_affordance_family)
                    })
                    .collect()
            })
            .unwrap_or_default();
        families.sort();
        families
    }

    /// Normalizes an affordance ID such as `"affordance:reconcile:op:alert:abc123"` down to its
    /// semantic family `"affordance:reconcile"` so cloned runs with distinct ephemeral operation/plan
    /// IDs compare strictly on affordance availability.
    fn normalize_affordance_family(id: &str) -> String {
        let mut parts = id.split(':');
        let first = parts.next().unwrap_or("");
        let second = parts.next();
        match second {
            Some(kind) => format!("{first}:{kind}"),
            None => first.to_owned(),
        }
    }

    fn collect_epistemic_tags(
        val: &Value,
        knowledge_states: &mut BTreeSet<String>,
        provenance_classes: &mut BTreeSet<String>,
    ) {
        match val {
            Value::Object(map) => {
                for (k, v) in map {
                    if matches!(k.as_str(), "knowledgeState" | "knowledge_state")
                        && let Some(t) = v.text()
                    {
                        knowledge_states.insert(t.to_owned());
                    } else if matches!(
                        k.as_str(),
                        "provenance" | "provenanceClass" | "provenance_class"
                    ) && let Some(t) = v.text()
                    {
                        provenance_classes.insert(t.to_owned());
                    }
                    collect_epistemic_tags(v, knowledge_states, provenance_classes);
                }
            }
            Value::Array(items) => {
                for item in items {
                    collect_epistemic_tags(item, knowledge_states, provenance_classes);
                }
            }
            _ => {}
        }
    }

    fn compute_transcript_digest(steps: &[VerifiedEquivalenceStep]) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text(TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN);
        e.text("transcript");
        e.u64(steps.len() as u64);
        for s in steps {
            e.text(&s.step_label);
            e.u8(s.mode.tag());
            e.text(&s.operation_id);
            e.text(&s.outcome);
            encode_opt_str(&mut e, s.error_id.as_deref());
            e.digest(s.agreed_projection_digest);
        }
        ContentDigest::sha256(&e.finish())
    }

    fn compute_receipt_digest(r: &TranscriptEquivalenceReceipt) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text(TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN);
        e.text(&r.scenario_id);
        e.u64(r.seed);
        e.i128(r.evaluated_at.0);
        match &r.crosswalk_parity {
            Some(cp) => {
                e.bool(true);
                e.u64(cp.registered_operations as u64);
                e.u64(cp.advertised_mcp_tools as u64);
                e.bool(cp.zero_unregistered_verbs);
                e.bool(cp.scope_override_hardened);
            }
            None => e.bool(false),
        }
        e.u64(r.steps.len() as u64);
        for s in &r.steps {
            e.text(&s.step_label);
            e.u8(s.mode.tag());
            e.text(&s.operation_id);
            e.text(&s.outcome);
            encode_opt_str(&mut e, s.error_id.as_deref());
            e.digest(s.agreed_projection_digest);
        }
        e.digest(r.rust_api_transcript_digest);
        e.digest(r.cli_binary_transcript_digest);
        e.digest(r.mcp_stdio_transcript_digest);
        e.bool(r.egress_clean_verified);
        ContentDigest::sha256(&e.finish())
    }

    fn encode_opt_str(e: &mut CanonicalEncoder, val: Option<&str>) {
        match val {
            Some(s) => {
                e.bool(true);
                e.text(s);
            }
            None => e.bool(false),
        }
    }

    fn encode_str_list(e: &mut CanonicalEncoder, list: &[String]) {
        e.u64(list.len() as u64);
        for item in list {
            e.text(item);
        }
    }

    /// Normalizes ONLY run-specific wall-clock nanosecond timestamps (`<15..=20 digits> ns`),
    /// ephemeral loopback ports (`127.0.0.1:<port>`), and session/plan/operation digest suffixes inside
    /// human degradation prose when comparing cloned-root stateful runs across sequential surfaces.
    fn normalize_ephemeral_degradation_text(raw: &str) -> String {
        const PUNCT: [char; 8] = ['.', ',', ';', ')', ':', '`', '\'', '"'];
        let mut tokens: Vec<String> = Vec::new();
        for tok in raw.split(' ') {
            let after_lead = tok.trim_start_matches(['(', '`', '\'', '"']);
            let lead = &tok[..tok.len() - after_lead.len()];
            let trimmed = after_lead.trim_end_matches(PUNCT);
            let suffix = &after_lead[trimmed.len()..];
            if trimmed.len() >= 15 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                tokens.push(format!("{lead}<TIMESTAMP_NS>{suffix}"));
            } else if let Some(rest) = trimmed.strip_prefix("127.0.0.1:")
                && !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_digit())
            {
                tokens.push(format!("{lead}127.0.0.1:<PORT>{suffix}"));
            } else if let Some(hex) = trimmed.strip_prefix("sha256:")
                && hex.len() == 64
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                tokens.push(format!("{lead}sha256:<DIGEST>{suffix}"));
            } else if trimmed.starts_with("session:")
                || trimmed.starts_with("handoff:")
                || trimmed.starts_with("plan:")
                || trimmed.starts_with("episode:")
                || trimmed.starts_with("case:")
                || trimmed.starts_with("finding:")
                || trimmed.starts_with("claim:")
                || trimmed.starts_with("op:")
                || trimmed.starts_with("operation:")
                || trimmed.starts_with("obligation:")
            {
                let parts: Vec<&str> = trimmed.split(':').collect();
                if parts.len() >= 3 {
                    tokens.push(format!("{lead}{}:{}:<ID>{suffix}", parts[0], parts[1]));
                } else {
                    let prefix = parts.first().copied().unwrap_or("id");
                    tokens.push(format!("{lead}{prefix}:<ID>{suffix}"));
                }
            } else {
                tokens.push(tok.to_owned());
            }
        }
        tokens.join(" ")
    }
}

pub use harness_driver::{
    CanonicalStepProjection, CrosswalkParitySummary, EquivalenceMode, MAX_MCP_RESPONSE_LINE_BYTES,
    McpStdioDriver, SurfaceExecution, TRANSCRIPT_EQUIVALENCE_RECEIPT_DOMAIN,
    TranscriptEquivalenceError, TranscriptEquivalenceReceipt, VerifiedEquivalenceStep,
    project_surface_step, run_cli_binary_surface, run_rust_api_surface, seal_equivalence_receipt,
    verify_three_surface_step,
};

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn Error>>;

    // Keep the full registered basis on the wire even in the small projection
    // controls. A partial basis would mask the exact property under test.
    fn response_fixture(operation: &str, schema: &str, privacy: &str) -> String {
        let basis = fss_cli::agent_json::contract_basis(
            &fss_core::contract_basis::reference_contract_basis(),
        );
        format!(
            r#"{{"schema":"fss.agent_response_envelope.v1","contractBasis":{basis},"operationId":"{operation}","payloadSchema":"{schema}","payload":null,"outcome":"ok","taskState":"none","errorId":null,"recoveryClass":"safe_read_retry","safeRetry":"yes_same_request","effectivePrivacyProjection":{privacy}}}"#
        )
    }

    #[test]
    fn uniform_bad_wait_replies_cannot_be_normalized_into_agreement() -> TestResult {
        let refusal = response_fixture(
            "AOP-009",
            "fss.operation_receipt.v1",
            r#"{"purpose":"review","policyGenerationId":"privacy-epoch:1","allowedDomains":[],"redactedDomains":["media"]}"#,
        )
        .replace(r#""outcome":"ok""#, r#""outcome":"refused""#)
        .replace(r#""errorId":null"#, r#""errorId":"ERR-OP-RECEIPT-UNAVAILABLE-001""#)
        .replace("safe_read_retry", "operator_action_required")
        .replace("yes_same_request", "no");
        let damaged = [
            refusal.replace(
                "ERR-OP-RECEIPT-UNAVAILABLE-001",
                "ERR-OP-PRECONDITION-FAILED-001",
            ),
            refusal.replace(
                "ERR-OP-RECEIPT-UNAVAILABLE-001",
                "ERR-ALERT-APPROVAL-STALE-001",
            ),
            refusal.replace("ERR-OP-RECEIPT-UNAVAILABLE-001", "ERR-WAIT-UNKNOWN-987"),
            refusal.replace("ERR-OP-RECEIPT-UNAVAILABLE-001", "ERR-OP-TIMEOUT-001"),
            refusal.replace("AOP-009", "AOP-007"),
            refusal.replace("operation_receipt", "agent_control_plan"),
            refusal.replace("operator_action_required", "refresh_and_retry"),
            refusal.replace(r#""safeRetry":"no""#, r#""safeRetry":"yes_same_request""#),
            refusal.replace("errorRegistryDigest", "absentRegistryDigest"),
            refusal.replace("sha256:", "sha256:0"),
            refusal.replace(r#""outcome":"refused""#, r#""outcome":"ok""#),
        ];
        for surface in [
            SurfaceKind::RustApi,
            SurfaceKind::Cli,
            SurfaceKind::Mcp,
            SurfaceKind::EnvelopeDispatch,
        ] {
            let project = |reply: &str, failed: bool| {
                project_surface_response(
                    surface,
                    failed,
                    reply,
                    1,
                    &NormalizationPolicy::stateful_clone(),
                    &TokenNormalizer::none(),
                )
            };
            let step = |reply: &str, code: i32| {
                project_surface_step(
                    "wait",
                    &SurfaceExecution {
                        surface,
                        succeeded: code == 0,
                        exit_code: (surface != SurfaceKind::Mcp).then_some(code),
                        envelope_json: reply.to_owned(),
                    },
                    EquivalenceMode::CanonicalSemanticClonedRoots,
                )
            };
            project(&refusal, true)?;
            step(&refusal, 5)?;
            for (index, bad) in damaged.iter().enumerate() {
                assert_ne!(&refusal, bad, "ineffective mutation {index}");
                assert!(
                    matches!(
                        project(bad, true),
                        Err(EquivalenceError::InvalidSurfaceJson { .. })
                    ),
                    "unrejected projection {index}"
                );
                assert!(
                    matches!(
                        step(bad, 5),
                        Err(TranscriptEquivalenceError::InvalidEnvelope { .. })
                    ),
                    "unrejected step {index}"
                );
            }
            assert!(project(&refusal, false).is_err());
            assert!(step(&refusal, 0).is_err());
            if surface != SurfaceKind::Mcp {
                // A generic non-zero process status is insufficient.
                assert!(step(&refusal, 1).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn shared_privacy_projection_drift_is_refused_before_comparison() -> TestResult {
        let policy = NormalizationPolicy::stateful_clone();
        let tokens = TokenNormalizer::none();
        let valid = response_fixture(
            "AOP-005",
            "fss.agent_cognitive_envelope.v1",
            r#"{"purpose":"review","policyGenerationId":"privacy-epoch:0","allowedDomains":[],"redactedDomains":["media"]}"#,
        );
        let boundary = valid
            .replace("review", &"é".repeat(1024))
            .replace("privacy-epoch:0", &"p".repeat(256))
            .replace(r#"["media"]"#, &strings(["media"; 256]));
        let bad = [
            r#"{"schema":"fss.agent_response_envelope.v1"}"#.to_owned(),
            valid.replace(r#""purpose":"review","#, ""),
            valid.replace("review", ""),
            valid.replace("review", &"é".repeat(1025)),
            valid.replace("privacy-epoch:0", &"p".repeat(257)),
            valid.replace("privacy-epoch:0", ":missing"),
            valid.replace("privacy-epoch:0", "a b"),
            valid.replace("[]", "null"),
            valid.replace("[]", "[false]"),
            valid.replace(r#"["media"]"#, &strings(["media"; 257])),
            valid.replace("media", ""),
            valid.replace("media", &"x".repeat(1025)),
            valid.replace(r#""purpose":"#, r#""auditRequired":true,"purpose":"#),
        ];
        for surface in [
            SurfaceKind::RustApi,
            SurfaceKind::Cli,
            SurfaceKind::Mcp,
            SurfaceKind::EnvelopeDispatch,
        ] {
            let project =
                |json: &str| project_surface_response(surface, false, json, 1, &policy, &tokens);
            let step = |json: &str| {
                project_surface_step(
                    "privacy",
                    &SurfaceExecution {
                        surface,
                        succeeded: true,
                        exit_code: Some(0),
                        envelope_json: json.to_owned(),
                    },
                    EquivalenceMode::BitExactSharedRoot,
                )
            };
            for json in [&valid, &boundary] {
                project(json)?;
                step(json)?;
            }
            for json in &bad {
                assert!(matches!(
                    project(json),
                    Err(EquivalenceError::InvalidSurfaceJson { detail, .. })
                        if detail.contains("effectivePrivacyProjection")
                ));
                assert!(matches!(
                    step(json),
                    Err(TranscriptEquivalenceError::InvalidEnvelope { detail, .. })
                        if detail.contains("effectivePrivacyProjection")
                ));
            }
        }
        Ok(())
    }

    fn privacy_response() -> String {
        response_fixture(
            "AOP-005",
            "fss.agent_cognitive_envelope.v1",
            r#"{"purpose":"review","policyGenerationId":"privacy-epoch:1","allowedDomains":["reports"],"redactedDomains":["media"]}"#,
        )
    }

    #[test]
    fn privacy_values_survive_clone_normalization() -> TestResult {
        let policy = NormalizationPolicy::stateful_clone();
        let mut tokens = TokenNormalizer::stateful_clone();
        tokens.push("media", "reports")?;
        let valid = privacy_response();
        let project =
            |surface, json| project_surface_response(surface, false, json, 1, &policy, &tokens);
        let row = compare_step(
            0,
            "privacy",
            "AOP-005",
            &policy,
            project(SurfaceKind::RustApi, &valid)?,
            project(SurfaceKind::Cli, &valid)?,
            project(SurfaceKind::Mcp, &valid.replace("media", "reports"))?,
        )?;
        assert!(!row.equivalent);
        Ok(())
    }

    #[test]
    fn privacy_drift_is_refused_in_both_step_modes() {
        let exec = |surface, json: &str| SurfaceExecution {
            surface,
            succeeded: true,
            exit_code: Some(0),
            envelope_json: json.to_owned(),
        };
        let valid = privacy_response();
        let api = exec(SurfaceKind::RustApi, &valid);
        for mode in [
            EquivalenceMode::BitExactSharedRoot,
            EquivalenceMode::CanonicalSemanticClonedRoots,
        ] {
            for changed in [
                valid.replace("review", "record"),
                valid.replace("privacy-epoch:1", "privacy-epoch:2"),
                valid.replace("reports", "footage"),
                valid.replace("media", "pixels"),
            ] {
                for (cli, mcp) in [
                    (valid.as_str(), changed.as_str()),
                    (changed.as_str(), valid.as_str()),
                    (changed.as_str(), changed.as_str()),
                ] {
                    assert!(matches!(
                        verify_three_surface_step(
                            "privacy",
                            mode,
                            &api,
                            &exec(SurfaceKind::Cli, cli),
                            &exec(SurfaceKind::Mcp, mcp),
                        ),
                        Err(TranscriptEquivalenceError::SurfaceSemanticDivergence { .. })
                    ));
                }
            }
        }
    }

    fn sample_envelope(
        outcome: &str,
        error_id: &str,
        payload_digest: &str,
        decision_fp: &str,
        extra_payload_field: &str,
    ) -> String {
        let basis = fss_cli::agent_json::contract_basis(
            &fss_core::contract_basis::reference_contract_basis(),
        );
        format!(
            r#"{{"schema":"fss.agent_response_envelope.v1","contractBasis":{basis},"operationId":"AOP-003","principalId":"principal:test-owner","effectiveViewId":"AVIEW-002","effectiveCapabilities":["CAP-AGENT-SITUATION-READ-001"],
            "effectivePrivacyProjection":{{"purpose":"review","policyGenerationId":"privacy-epoch:0","allowedDomains":[],"redactedDomains":["media"]}},
            "outcome":"{outcome}","errorId":{error_id},"payloadSchema":"fss.situation_capsule.v1","payload":{{"worldEnvelope":{{"worldEnvelopeDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"extra":"{extra_payload_field}","createdAtNs":"100"}},"payloadDigest":"{payload_digest}","epistemicState":"known","completeness":"complete","warnings":[],"contradictions":[],"degradation":[],"affordances":[{{"affordanceId":"affordance:orient:query","robustnessClass":"robust"}}],"decisionFingerprint":"{decision_fp}","recoveryClass":"safe_read_retry","safeRetry":"yes_same_request","resnapshotRequired":false,"createdAtNs":"100"}}"#
        )
    }

    #[test]
    fn exact_policy_passes_bit_identical_reordered_json() -> TestResult {
        let policy = NormalizationPolicy::exact();
        let tokens = TokenNormalizer::none();
        let a = sample_envelope(
            "ok",
            "null",
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "same",
        );
        // Same semantic object with keys in different lexical order -> canonical digest MUST match.
        let b = r#"{"createdAtNs":"100","resnapshotRequired":false,"safeRetry":"yes_same_request","recoveryClass":"safe_read_retry","decisionFingerprint":"sha256:2222222222222222222222222222222222222222222222222222222222222222","affordances":[{"robustnessClass":"robust","affordanceId":"affordance:orient:query"}],"degradation":[],"contradictions":[],"warnings":[],"completeness":"complete","epistemicState":"known","payloadDigest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","payload":{"createdAtNs":"100","extra":"same","worldEnvelope":{"worldEnvelopeDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},"payloadSchema":"fss.situation_capsule.v1","errorId":null,"outcome":"ok","effectiveCapabilities":["CAP-AGENT-SITUATION-READ-001"],
            "effectivePrivacyProjection":{"redactedDomains":["media"],"allowedDomains":[],"policyGenerationId":"privacy-epoch:0","purpose":"review"},
            "effectiveViewId":"AVIEW-002","principalId":"principal:test-owner","operationId":"AOP-003","contractBasis":BASIS,"schema":"fss.agent_response_envelope.v1"}"#
            .replace("BASIS", &fss_cli::agent_json::contract_basis(&fss_core::contract_basis::reference_contract_basis()));

        let p_api =
            project_surface_response(SurfaceKind::RustApi, false, &a, 10, &policy, &tokens)?;
        let p_cli = project_surface_response(SurfaceKind::Cli, false, &b, 20, &policy, &tokens)?;
        let p_mcp = project_surface_response(SurfaceKind::Mcp, false, &a, 30, &policy, &tokens)?;
        let row = compare_step(0, "orient", "AOP-003", &policy, p_api, p_cli, p_mcp)?;
        assert!(row.equivalent, "mismatches: {:?}", row.mismatches);
        assert!(row.mismatches.is_empty());

        let report = build_report(vec![row])?;
        assert!(report.equivalent);
        assert!(!report.grants_effect_authority);
        assert_eq!(report.total_mismatches, 0);
        assert!(report.operations_covered.contains("AOP-003"));
        Ok(())
    }

    #[test]
    fn planted_single_field_divergences_fail_closed() -> TestResult {
        let policy = NormalizationPolicy::exact();
        let tokens = TokenNormalizer::none();
        let base = sample_envelope(
            "ok",
            "null",
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "same",
        );
        let cases = [
            (
                "outcome",
                sample_envelope(
                    "refused",
                    "null",
                    "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                    "same",
                ),
            ),
            (
                "errorId",
                sample_envelope(
                    "ok",
                    "\"ERR-AUTH-DENIED-001\"",
                    "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                    "same",
                ),
            ),
            (
                "payloadDigest",
                sample_envelope(
                    "ok",
                    "null",
                    "sha256:3333333333333333333333333333333333333333333333333333333333333333",
                    "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                    "same",
                ),
            ),
            (
                "decisionFingerprint",
                sample_envelope(
                    "ok",
                    "null",
                    "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    "sha256:4444444444444444444444444444444444444444444444444444444444444444",
                    "same",
                ),
            ),
            (
                "canonicalPayloadDigest",
                sample_envelope(
                    "ok",
                    "null",
                    "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                    "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                    "drifted",
                ),
            ),
        ];

        for (expected_field, mutated) in cases {
            let p_api =
                project_surface_response(SurfaceKind::RustApi, false, &base, 5, &policy, &tokens)?;
            let p_cli =
                project_surface_response(SurfaceKind::Cli, false, &base, 5, &policy, &tokens)?;
            let projected =
                project_surface_response(SurfaceKind::Mcp, false, &mutated, 5, &policy, &tokens);
            let p_mcp = if matches!(expected_field, "outcome" | "errorId") {
                assert!(matches!(
                    projected,
                    Err(EquivalenceError::InvalidSurfaceJson { .. })
                ));
                // Check the comparator independently of the earlier raw response rejection.
                let mut changed =
                    project_surface_response(SurfaceKind::Mcp, false, &base, 5, &policy, &tokens)?;
                if expected_field == "outcome" {
                    changed.outcome = Some("refused".to_owned());
                } else {
                    changed.error_id = Some("ERR-AUTH-DENIED-001".to_owned());
                }
                changed
            } else {
                projected?
            };
            let row = compare_step(0, expected_field, "AOP-003", &policy, p_api, p_cli, p_mcp)?;
            assert!(!row.equivalent, "expected failure for {expected_field}");
            assert!(
                row.mismatches.iter().any(|m| m.field == expected_field),
                "expected mismatch on `{expected_field}`, got {:?}",
                row.mismatches
            );
        }
        Ok(())
    }

    #[test]
    fn normalization_policy_forbids_stripping_protected_semantic_keys() {
        for protected in PROTECTED_SEMANTIC_KEYS {
            let mut policy = NormalizationPolicy::exact();
            policy.ignored_keys.insert((*protected).to_owned());
            let err = policy.validate();
            assert!(
                matches!(
                    err,
                    Err(EquivalenceError::InvalidNormalizationPolicy { .. })
                ),
                "protected key `{protected}` must be refused by validate()"
            );
        }
        assert!(NormalizationPolicy::exact().validate().is_ok());
        assert!(NormalizationPolicy::stateful_clone().validate().is_ok());
        assert_ne!(
            NormalizationPolicy::exact().policy_digest(),
            NormalizationPolicy::stateful_clone().policy_digest()
        );
    }

    #[test]
    fn empty_overbudget_and_invalid_step_counts_fail_closed() {
        let policy = NormalizationPolicy::exact();
        let tokens = TokenNormalizer::none();
        assert!(matches!(
            project_surface_response(SurfaceKind::Cli, false, "   ", 1, &policy, &tokens),
            Err(EquivalenceError::OutputBudgetExceeded { .. })
        ));
        let oversized = "x".repeat(MAX_SURFACE_OUTPUT_BYTES + 1);
        assert!(matches!(
            project_surface_response(SurfaceKind::Mcp, false, &oversized, 1, &policy, &tokens),
            Err(EquivalenceError::OutputBudgetExceeded { .. })
        ));
        assert!(matches!(
            project_surface_response(SurfaceKind::RustApi, false, "[1,2,3]", 1, &policy, &tokens),
            Err(EquivalenceError::InvalidSurfaceJson { .. })
        ));
        assert!(matches!(
            build_report(Vec::new()),
            Err(EquivalenceError::InvalidStepCount { observed: 0, .. })
        ));
    }

    #[test]
    fn stateful_clone_token_masking_is_opt_in_and_preserves_counts_and_prose() {
        let digest = "sha256:2a66dff2340be41e1fd7c04f567e3421dbc6be1d69f1e3fdcc778a0bd6461d55";
        let anchor = "anchor:3f3e90e95f59458c:11:e7:d37ac53c44974ae7fa37805b26fb02f02d56703a7ca887b95534bbd9a72f7a20";
        let sample = format!(
            "Session session:0123456789abcdef expires at 1796422979035168000 ns; count 1600; published {digest}; moved to {anchor}"
        );
        assert_eq!(TokenNormalizer::none().apply(&sample), sample);
        assert_eq!(
            TokenNormalizer::stateful_clone().apply(&sample),
            "Session session:<HEX_ID> expires at <UNIX_NS> ns; count 1600; published <SHA256>; moved to anchor:3f3e90e95f59458c:11:e7:<ANCHOR_BINDING>"
        );
    }

    #[test]
    fn exact_policy_refuses_non_noop_token_normalizer() -> TestResult {
        let policy = NormalizationPolicy::exact();
        let sample = sample_envelope(
            "ok",
            "null",
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "same",
        );
        assert!(matches!(
            project_surface_response(
                SurfaceKind::RustApi,
                false,
                &sample,
                1,
                &policy,
                &TokenNormalizer::stateful_clone(),
            ),
            Err(EquivalenceError::InvalidNormalizationPolicy { .. })
        ));
        let mut lit = TokenNormalizer::none();
        lit.push("same", "<REPLACED>")?;
        assert!(matches!(
            project_surface_response(SurfaceKind::Cli, false, &sample, 1, &policy, &lit),
            Err(EquivalenceError::InvalidNormalizationPolicy { .. })
        ));
        Ok(())
    }

    #[test]
    fn doctor_schema_cannot_bypass_non_doctor_operation_check() -> TestResult {
        let policy = NormalizationPolicy::exact();
        let tokens = TokenNormalizer::none();
        let doctor = r#"{"schema":"fss.doctor.v1","verdict":"ok","possibly_stale":false}"#;
        let p_api =
            project_surface_response(SurfaceKind::RustApi, false, doctor, 1, &policy, &tokens)?;
        let p_cli = project_surface_response(SurfaceKind::Cli, false, doctor, 1, &policy, &tokens)?;
        let p_mcp = project_surface_response(SurfaceKind::Mcp, false, doctor, 1, &policy, &tokens)?;

        let ok_row = compare_step(
            0,
            "doctor",
            "AOP-014",
            &policy,
            p_api.clone(),
            p_cli.clone(),
            p_mcp.clone(),
        )?;
        assert!(ok_row.equivalent, "mismatches: {:?}", ok_row.mismatches);

        let bad_row = compare_step(1, "fake-orient", "AOP-003", &policy, p_api, p_cli, p_mcp)?;
        assert!(!bad_row.equivalent);
        assert!(
            bad_row
                .mismatches
                .iter()
                .any(|m| m.field == "expected_operation_id(AOP-003)")
        );
        Ok(())
    }

    #[test]
    fn token_masking_respects_word_boundaries_and_preserves_case_id_and_malformed_entries()
    -> TestResult {
        let norm = TokenNormalizer::stateful_clone();
        let intact = "replan:0123456789abcdef impression:0123456789abcdef notsha256:2a66dff2340be41e1fd7c04f567e3421dbc6be1d69f1e3fdcc778a0bd6461d55 reanchor:3f3e90e95f59458c:11:e7:d37ac53c44974ae7fa37805b26fb02f02d56703a7ca887b95534bbd9a72f7a20";
        assert_eq!(norm.apply(intact), intact);

        // Caller-specified caseId is NOT ignored in stateful_clone policy.
        assert!(
            !NormalizationPolicy::stateful_clone()
                .ignored_keys
                .contains("caseId")
        );

        // Non-string array entries and malformed affordances must not vanish silently.
        let malformed_env = privacy_response().replace(
            r#""payload":null"#,
            r#""payload":null,"warnings":[123,"ok"],"affordances":[42,{"robustnessClass":"robust"}]"#,
        );
        let proj = project_surface_response(
            SurfaceKind::Cli,
            false,
            &malformed_env,
            1,
            &NormalizationPolicy::exact(),
            &TokenNormalizer::none(),
        )?;
        assert!(proj.warnings.iter().any(|w| w.contains("<non-string:123>")));
        assert!(
            proj.control_envelope
                .iter()
                .any(|a| a.affordance_id == "<non-object-affordance>")
        );
        assert!(
            proj.control_envelope
                .iter()
                .any(|a| a.affordance_id == "<missing-affordance-id>")
        );

        // Control characters in diff hints must be sanitized.
        let hint = first_diff_hint("a", "ok\x1b[31mred\n", "b", "ok\x1b[32mgreen\n");
        assert!(!hint.contains('\x1b'));
        assert!(!hint.contains('\n'));
        Ok(())
    }
}
