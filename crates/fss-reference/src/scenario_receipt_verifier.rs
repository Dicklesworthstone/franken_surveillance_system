#![forbid(unsafe_code)]
//! Cold-host independent scenario receipt verifier across media replay and mission handoff
//! (`RC-48` / `RC-T41`, `GOAL-021`/`GOAL-022`/`GOAL-023`).
//!
//! Reads ONLY root-last published artifacts (`LocalRootPublisher` + `audit_local_roots` +
//! `read_verified`), authorized handles, and live versioned architecture registries
//! (`architecture/stable_id_resolution.json`, `architecture/agent_operations.json`,
//! `architecture/agent_views.json`) on a cold host with an empty reader cache and an independent
//! principal.
//!
//! Core guarantees:
//! - Detects spliced, individually plausible histories even when every producer reports success.
//! - Keeps distinct fixtures, branches, and timelines for all 15 canonical North Star scenarios
//!   `NS-1`..`NS-15`, including the collided legacy headings (`NS-9` -> `NS-9` / `NS-14` and
//!   `NS-10` -> `NS-10` / `NS-15`), refusing any incompatible timeline merge.
//! - Enforces exact ordered batch ancestry and 5-generation joins (`source`, `model`, `pose`,
//!   `policy`, `grant`) against the exact scenario, session, and projection view.
//! - Enforces zero effect authority in handoffs (derived directly from `agent_operations.json`),
//!   zero second attempts after lost acknowledgment, at most one authorized commit across
//!   concurrently racing writers, lease expiry checks, and faithful preservation of every
//!   contradiction, pending/indeterminate effect, withheld private state, redaction, warning, and
//!   unknown.
//! - Separates `ExplicitlyBlocked` upstream prerequisites (`FSS-199`, `FSS-240`, `RC-29`) from
//!   `RefusedJoinFailure` without flattening either into silence.
//! - Maintains separate verification counters for all 15 scenarios, all 14 agent operations
//!   (`AOP-001`..`AOP-014`), and all 8 views (`AVIEW-001`..`AVIEW-008`), plus versioned `FSSR`
//!   v1/v2 durable wire serialization, upgrade migration, and checked rollback with explicit
//!   omission reporting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use fss_core::json_input::{self, Value};
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
};
use fss_object::{HostSpoolIo, ObjectManifest, SpoolLimits};
use fss_publication::custody_audit::{CustodyAuditLimits, audit_local_roots};
use fss_publication::{
    LocalPublicationLimits, LocalRootPublisher, SlotName, inspect, read_verified,
};

/// Stable bead identifier for the scenario receipt verifier implementation.
pub const RC_48_BEAD_ID: &str = "fss-rc-bridge-epic-tzu2o.76";
/// Stable bead identifier for the companion cross-boundary substitution proof.
pub const RC_T41_BEAD_ID: &str = "fss-rc-bridge-epic-tzu2o.77";
/// Primary goal identifier advanced by this verifier.
pub const RC_48_GOAL_ID: &str = "GOAL-023";
/// Internal wire format tag (not an unregistered external schema claim).
pub const SCENARIO_RECEIPT_INTERNAL_TAG: &str = "fss-internal-scenario-receipt-verifier";
/// Binary magic for persisted scenario verification receipts.
pub const FSSR_MAGIC: [u8; 4] = *b"FSSR";
/// Version 1 durable receipt format.
pub const FSSR_VERSION_V1: u16 = 1;
/// Version 2 durable receipt format (adds legacy alias, title digest, principal diff, upstream links).
pub const FSSR_VERSION_V2: u16 = 2;

/// Expected number of canonical North Star scenarios (`NS-1`..`NS-15`).
pub const EXPECTED_SCENARIO_COUNT: usize = 15;
/// Expected number of canonical agent operations (`AOP-001`..`AOP-014`).
pub const EXPECTED_OPERATION_COUNT: usize = 14;
/// Expected number of canonical agent views (`AVIEW-001`..`AVIEW-008`).
pub const EXPECTED_VIEW_COUNT: usize = 8;

/// Cooperative cancellation error identity.
pub const ERR_SCENARIO_VERIFY_CANCELLED: &str = "ERR-SCENARIO-VERIFY-CANCELLED-001";
/// Non-empty cold reader cache refusal identity.
pub const ERR_SCENARIO_VERIFY_CACHE: &str = "ERR-SCENARIO-VERIFY-CACHE-001";
/// Attempted write/effect during read-only replay refusal identity.
pub const ERR_SCENARIO_VERIFY_READONLY: &str = "ERR-SCENARIO-VERIFY-READONLY-001";
/// Consulted private cache or conversational context refusal identity.
pub const ERR_SCENARIO_VERIFY_PRIVATE_CTX: &str = "ERR-SCENARIO-VERIFY-PRIVATE-CTX-001";
/// Incompatible timeline merge (e.g., merging collided legacy NS-9/NS-14 or NS-10/NS-15).
pub const ERR_SCENARIO_VERIFY_TIMELINE_MERGE: &str = "ERR-SCENARIO-VERIFY-TIMELINE-MERGE-001";
/// Valid-but-swapped root or foreign scenario/branch artifact refusal identity.
pub const ERR_SCENARIO_VERIFY_SWAPPED_ROOT: &str = "ERR-SCENARIO-VERIFY-SWAPPED-ROOT-001";
/// Ordered batch ancestry break or spliced batch refusal identity.
pub const ERR_SCENARIO_VERIFY_ANCESTRY: &str = "ERR-SCENARIO-VERIFY-ANCESTRY-001";
/// Source/model/pose/policy/grant generation join mismatch refusal identity.
pub const ERR_SCENARIO_VERIFY_GENERATION: &str = "ERR-SCENARIO-VERIFY-GENERATION-001";
/// Effect authority traveling with a handoff refusal identity.
pub const ERR_SCENARIO_VERIFY_EFFECT_AUTH: &str = "ERR-SCENARIO-VERIFY-EFFECT-AUTH-001";
/// Expired lease or unauthorized work-claim authority refusal identity.
pub const ERR_SCENARIO_VERIFY_EXPIRED_LEASE: &str = "ERR-SCENARIO-VERIFY-EXPIRED-LEASE-001";
/// Concurrent racing writers violating single-owner fencing refusal identity.
pub const ERR_SCENARIO_VERIFY_WRITER_RACE: &str = "ERR-SCENARIO-VERIFY-WRITER-RACE-001";
/// Forbidden second dispatch attempt after lost acknowledgment refusal identity.
pub const ERR_SCENARIO_VERIFY_LOST_ACK_RETRY: &str = "ERR-SCENARIO-VERIFY-LOST-ACK-RETRY-001";
/// Omitted critical contradiction in handoff/projection refusal identity.
pub const ERR_SCENARIO_VERIFY_OMITTED_CONTRADICTION: &str =
    "ERR-SCENARIO-VERIFY-OMITTED-CONTRADICTION-001";
/// Omitted pending archive obligation or indeterminate effect refusal identity.
pub const ERR_SCENARIO_VERIFY_OMITTED_EFFECT: &str = "ERR-SCENARIO-VERIFY-OMITTED-EFFECT-001";
/// Omitted critical warning or unknown refusal identity.
pub const ERR_SCENARIO_VERIFY_OMITTED_WARNING: &str = "ERR-SCENARIO-VERIFY-OMITTED-WARNING-001";
/// Unregistered operation/view, missing required section, or token budget exceeded.
pub const ERR_SCENARIO_VERIFY_VIEW_BUDGET: &str = "ERR-SCENARIO-VERIFY-VIEW-BUDGET-001";
/// Cross-principal canonical decision divergence or unjustified projection difference.
pub const ERR_SCENARIO_VERIFY_PRINCIPAL_DIFF: &str = "ERR-SCENARIO-VERIFY-PRINCIPAL-DIFF-001";
/// Work budget exhausted during bounded cold verification.
pub const ERR_SCENARIO_VERIFY_WORK_BUDGET: &str = "ERR-SCENARIO-VERIFY-WORK-BUDGET-001";
/// Wire decoding, magic, version, or trailer integrity error.
pub const ERR_SCENARIO_VERIFY_WIRE: &str = "ERR-SCENARIO-VERIFY-WIRE-001";
/// Registry parse/consistency failure.
pub const ERR_SCENARIO_VERIFY_REGISTRY: &str = "ERR-SCENARIO-VERIFY-REGISTRY-001";
/// Local root publication or custody audit I/O failure.
pub const ERR_SCENARIO_VERIFY_PUBLICATION: &str = "ERR-SCENARIO-VERIFY-PUBLICATION-001";

/// Legacy-ID collision resolution entry parsed from `architecture/stable_id_resolution.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NorthStarResolution {
    /// Legacy heading ID in the comprehensive plan (e.g., `"NS-9"` for both `NS-9` and `NS-14`).
    pub legacy_id: String,
    /// Exact scenario heading title.
    pub title: String,
    /// Canonical scenario identifier (`NS-1`..`NS-15`).
    pub canonical_id: String,
    /// Disposition (`"retained"` or `"legacy-collision-remapped"`).
    pub disposition: String,
    /// Published SHA-256 title digest (`"sha256:..."`).
    pub title_digest: String,
}

/// Agent operation specification parsed from `architecture/agent_operations.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegisteredOperation {
    /// Stable operation ID (`AOP-001`..`AOP-014`).
    pub id: String,
    /// Canonical operation name (e.g., `"session.open"`).
    pub name: String,
    /// Execution mode (e.g., `"read"`, `"effect_commit"`).
    pub mode: String,
    /// Default view (`AVIEW-001`..`AVIEW-008`).
    pub default_view: String,
    /// Whether crossing this operation crosses the effect boundary.
    pub effectful: bool,
    /// Whether this operation writes durable state.
    pub durable: bool,
    /// Required capabilities from the operation registry.
    pub required_capabilities: Vec<String>,
}

/// Agent view specification parsed from `architecture/agent_views.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegisteredView {
    /// Stable view ID (`AVIEW-001`..`AVIEW-008`).
    pub id: String,
    /// Canonical view name (`pulse`, `brief`, `case`, `forensic`, `operation`, `handoff`,
    /// `decision_diff`, `epistemic_map`).
    pub name: String,
    /// Target token budget.
    pub target_tokens: u64,
    /// Hard maximum token budget.
    pub maximum_tokens: u64,
    /// Required top-level section names for this view.
    pub required_sections: Vec<String>,
}

/// Live architecture registries loaded directly from the repository JSON files.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScenarioRegistries {
    /// All 15 canonical North Star scenario IDs (`NS-1`..`NS-15`).
    pub north_star_ids: Vec<String>,
    /// Exact legacy-collision resolutions keyed by canonical ID (`NS-9`, `NS-10`, `NS-14`, `NS-15`).
    pub collision_resolutions: BTreeMap<String, NorthStarResolution>,
    /// All 14 registered agent operations keyed by ID (`AOP-001`..`AOP-014`).
    pub operations: BTreeMap<String, RegisteredOperation>,
    /// Authoritative set of effectful capabilities (derived from `effectful == true` ops).
    pub effectful_capabilities: BTreeSet<String>,
    /// All 8 registered agent views keyed by ID (`AVIEW-001`..`AVIEW-008`).
    pub views: BTreeMap<String, RegisteredView>,
    /// SHA-256 digest over the exact registry files loaded.
    pub registries_digest: ContentDigest,
}

impl ScenarioRegistries {
    /// Parse and validate `stable_id_resolution.json`, `agent_operations.json`, and
    /// `agent_views.json` from the given repository root.
    pub fn load_from_repo(repo_root: &Path) -> Result<Self, ScenarioVerifyError> {
        let stable_bytes = std::fs::read(repo_root.join("architecture/stable_id_resolution.json"))
            .map_err(|e| {
                ScenarioVerifyError::registry(format!("read stable_id_resolution.json: {e}"))
            })?;
        let ops_bytes = std::fs::read(repo_root.join("architecture/agent_operations.json"))
            .map_err(|e| {
                ScenarioVerifyError::registry(format!("read agent_operations.json: {e}"))
            })?;
        let views_bytes = std::fs::read(repo_root.join("architecture/agent_views.json"))
            .map_err(|e| ScenarioVerifyError::registry(format!("read agent_views.json: {e}")))?;

        let stable_str = std::str::from_utf8(&stable_bytes).map_err(|e| {
            ScenarioVerifyError::registry(format!("utf8 stable_id_resolution.json: {e}"))
        })?;
        let ops_str = std::str::from_utf8(&ops_bytes).map_err(|e| {
            ScenarioVerifyError::registry(format!("utf8 agent_operations.json: {e}"))
        })?;
        let views_str = std::str::from_utf8(&views_bytes)
            .map_err(|e| ScenarioVerifyError::registry(format!("utf8 agent_views.json: {e}")))?;

        Self::parse_from_json(stable_str, ops_str, views_str)
    }

    /// Parse and validate from exact JSON texts (fail-closed on missing IDs, wrong counts, or
    /// missing collision remaps).
    pub fn parse_from_json(
        stable_json: &str,
        ops_json: &str,
        views_json: &str,
    ) -> Result<Self, ScenarioVerifyError> {
        let stable_val = json_input::parse(stable_json).map_err(|e| {
            ScenarioVerifyError::registry(format!("parse stable_id_resolution: {e}"))
        })?;
        let ops_val = json_input::parse(ops_json)
            .map_err(|e| ScenarioVerifyError::registry(format!("parse agent_operations: {e}")))?;
        let views_val = json_input::parse(views_json)
            .map_err(|e| ScenarioVerifyError::registry(format!("parse agent_views: {e}")))?;

        let stable_obj = stable_val
            .object()
            .ok_or_else(|| ScenarioVerifyError::registry("stable_id_resolution root not object"))?;
        let expected_obj = stable_obj
            .get("expected")
            .and_then(Value::object)
            .ok_or_else(|| ScenarioVerifyError::registry("missing expected object"))?;
        let ns_arr = expected_obj
            .get("northStarCanonicalIds")
            .and_then(Value::array)
            .ok_or_else(|| ScenarioVerifyError::registry("missing northStarCanonicalIds"))?;

        let mut north_star_ids = Vec::with_capacity(ns_arr.len());
        for item in ns_arr {
            let id = item
                .text()
                .ok_or_else(|| ScenarioVerifyError::registry("non-text northStarCanonicalId"))?;
            north_star_ids.push(id.to_owned());
        }
        if north_star_ids.len() != EXPECTED_SCENARIO_COUNT {
            return Err(ScenarioVerifyError::registry(format!(
                "expected {EXPECTED_SCENARIO_COUNT} canonical NS IDs, found {}",
                north_star_ids.len()
            )));
        }

        let res_arr = stable_obj
            .get("resolutions")
            .and_then(Value::array)
            .ok_or_else(|| ScenarioVerifyError::registry("missing resolutions array"))?;
        let mut collision_resolutions = BTreeMap::new();
        for item in res_arr {
            let obj = item
                .object()
                .ok_or_else(|| ScenarioVerifyError::registry("resolution entry not object"))?;
            let legacy_id = req_str(obj, "legacyId")?;
            if !legacy_id.starts_with("NS-") {
                continue;
            }
            let canonical_id = req_str(obj, "canonicalId")?;
            let title = req_str(obj, "title")?;
            let disposition = req_str(obj, "disposition")?;
            let title_digest = req_str(obj, "titleDigest")?;
            collision_resolutions.insert(
                canonical_id.clone(),
                NorthStarResolution {
                    legacy_id,
                    title,
                    canonical_id,
                    disposition,
                    title_digest,
                },
            );
        }
        for required_collided in ["NS-9", "NS-10", "NS-14", "NS-15"] {
            if !collision_resolutions.contains_key(required_collided) {
                return Err(ScenarioVerifyError::registry(format!(
                    "missing collision resolution for {required_collided}"
                )));
            }
        }

        let ops_obj = ops_val
            .object()
            .ok_or_else(|| ScenarioVerifyError::registry("agent_operations root not object"))?;
        let ops_arr = ops_obj
            .get("operations")
            .and_then(Value::array)
            .ok_or_else(|| ScenarioVerifyError::registry("missing operations array"))?;
        let mut operations = BTreeMap::new();
        let mut effectful_capabilities = BTreeSet::new();
        for item in ops_arr {
            let obj = item
                .object()
                .ok_or_else(|| ScenarioVerifyError::registry("operation entry not object"))?;
            let id = req_str(obj, "id")?;
            let name = req_str(obj, "name")?;
            let mode = req_str(obj, "mode")?;
            let default_view = req_str(obj, "defaultView")?;
            let effectful = obj
                .get("effectful")
                .and_then(Value::boolean)
                .ok_or_else(|| ScenarioVerifyError::registry("operation missing effectful bool"))?;
            let durable = obj
                .get("durable")
                .and_then(Value::boolean)
                .ok_or_else(|| ScenarioVerifyError::registry("operation missing durable bool"))?;
            let caps_arr = obj
                .get("requiredCapabilities")
                .and_then(Value::array)
                .ok_or_else(|| {
                    ScenarioVerifyError::registry("operation missing requiredCapabilities")
                })?;
            let mut required_capabilities = Vec::with_capacity(caps_arr.len());
            for cap in caps_arr {
                let c = cap
                    .text()
                    .ok_or_else(|| ScenarioVerifyError::registry("capability not text"))?;
                if effectful {
                    effectful_capabilities.insert(c.to_owned());
                }
                required_capabilities.push(c.to_owned());
            }
            operations.insert(
                id.clone(),
                RegisteredOperation {
                    id,
                    name,
                    mode,
                    default_view,
                    effectful,
                    durable,
                    required_capabilities,
                },
            );
        }
        if operations.len() != EXPECTED_OPERATION_COUNT {
            return Err(ScenarioVerifyError::registry(format!(
                "expected {EXPECTED_OPERATION_COUNT} agent operations, found {}",
                operations.len()
            )));
        }

        let views_obj = views_val
            .object()
            .ok_or_else(|| ScenarioVerifyError::registry("agent_views root not object"))?;
        let views_arr = views_obj
            .get("views")
            .and_then(Value::array)
            .ok_or_else(|| ScenarioVerifyError::registry("missing views array"))?;
        let mut views = BTreeMap::new();
        for item in views_arr {
            let obj = item
                .object()
                .ok_or_else(|| ScenarioVerifyError::registry("view entry not object"))?;
            let id = req_str(obj, "id")?;
            let name = req_str(obj, "name")?;
            let target_tokens = req_u64(obj, "targetTokens")?;
            let maximum_tokens = req_u64(obj, "maximumTokens")?;
            let sec_arr = obj
                .get("requiredSections")
                .and_then(Value::array)
                .ok_or_else(|| ScenarioVerifyError::registry("view missing requiredSections"))?;
            let mut required_sections = Vec::with_capacity(sec_arr.len());
            for s in sec_arr {
                let st = s
                    .text()
                    .ok_or_else(|| ScenarioVerifyError::registry("section name not text"))?;
                required_sections.push(st.to_owned());
            }
            views.insert(
                id.clone(),
                RegisteredView {
                    id,
                    name,
                    target_tokens,
                    maximum_tokens,
                    required_sections,
                },
            );
        }
        if views.len() != EXPECTED_VIEW_COUNT {
            return Err(ScenarioVerifyError::registry(format!(
                "expected {EXPECTED_VIEW_COUNT} agent views, found {}",
                views.len()
            )));
        }

        let mut enc = CanonicalEncoder::new();
        enc.text("scenario_registries");
        enc.bytes(stable_json.as_bytes());
        enc.bytes(ops_json.as_bytes());
        enc.bytes(views_json.as_bytes());
        let registries_digest = ContentDigest::sha256(&enc.finish());

        Ok(Self {
            north_star_ids,
            collision_resolutions,
            operations,
            effectful_capabilities,
            views,
            registries_digest,
        })
    }
}

fn req_str(obj: &BTreeMap<String, Value>, key: &str) -> Result<String, ScenarioVerifyError> {
    obj.get(key)
        .and_then(Value::text)
        .map(ToOwned::to_owned)
        .ok_or_else(|| ScenarioVerifyError::registry(format!("missing text field `{key}`")))
}

fn req_u64(obj: &BTreeMap<String, Value>, key: &str) -> Result<u64, ScenarioVerifyError> {
    let n = obj
        .get(key)
        .and_then(Value::integer)
        .ok_or_else(|| ScenarioVerifyError::registry(format!("missing integer field `{key}`")))?;
    u64::try_from(n)
        .map_err(|_| ScenarioVerifyError::registry(format!("negative/overflow `{key}`")))
}

/// Exact 5-generation provenance tuple joined to every scenario receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenerationTuple {
    /// Immutable source / sensor / firmware generation.
    pub source_generation: String,
    /// Immutable model / artifact package generation.
    pub model_generation: String,
    /// Immutable camera / twin pose calibration generation.
    pub pose_generation: String,
    /// Immutable privacy / retention / alert policy generation.
    pub policy_generation: String,
    /// Immutable principal capability / grant generation.
    pub grant_generation: String,
}

impl GenerationTuple {
    /// Canonical deterministic SHA-256 digest of this exact 5-generation tuple.
    #[must_use]
    pub fn canonical_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss-internal-generation-tuple");
        enc.text(&self.source_generation);
        enc.text(&self.model_generation);
        enc.text(&self.pose_generation);
        enc.text(&self.policy_generation);
        enc.text(&self.grant_generation);
        ContentDigest::sha256(&enc.finish())
    }
}

/// One node in a scenario branch's ordered `EvidenceDeltaBatch` ancestry chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchAncestryNode {
    /// Strictly increasing 1-based batch sequence within this branch.
    pub sequence: u64,
    /// Stable batch identifier.
    pub batch_id: String,
    /// Digest of the immediately preceding batch (or genesis sentinel for sequence 1).
    pub parent_batch_digest: ContentDigest,
    /// Digest of the batch's evidence payload.
    pub payload_digest: ContentDigest,
    /// Canonical batch digest binding scenario, branch, sequence, parent, generations, payload.
    pub batch_digest: ContentDigest,
}

impl BatchAncestryNode {
    /// Compute the deterministic genesis parent digest for a specific scenario and branch.
    #[must_use]
    pub fn genesis_parent(scenario_id: &str, branch_id: &str) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss-internal-batch-genesis");
        enc.text(scenario_id);
        enc.text(branch_id);
        ContentDigest::sha256(&enc.finish())
    }

    /// Compute the canonical digest for a batch node.
    #[must_use]
    pub fn compute_digest(
        scenario_id: &str,
        branch_id: &str,
        sequence: u64,
        batch_id: &str,
        parent_batch_digest: ContentDigest,
        generations: &GenerationTuple,
        payload_digest: ContentDigest,
    ) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss-internal-batch-node");
        enc.text(scenario_id);
        enc.text(branch_id);
        enc.u64(sequence);
        enc.text(batch_id);
        parent_batch_digest.encode_canonical(&mut enc);
        generations.canonical_digest().encode_canonical(&mut enc);
        payload_digest.encode_canonical(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    /// Build a sealed batch ancestry node.
    #[must_use]
    pub fn sealed(
        scenario_id: &str,
        branch_id: &str,
        sequence: u64,
        batch_id: impl Into<String>,
        parent_batch_digest: ContentDigest,
        generations: &GenerationTuple,
        payload_digest: ContentDigest,
    ) -> Self {
        let batch_id = batch_id.into();
        let batch_digest = Self::compute_digest(
            scenario_id,
            branch_id,
            sequence,
            &batch_id,
            parent_batch_digest,
            generations,
            payload_digest,
        );
        Self {
            sequence,
            batch_id,
            parent_batch_digest,
            payload_digest,
            batch_digest,
        }
    }
}

/// Faithful representation of withheld private state (never flattened to null or omitted).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WithheldPrivateState {
    /// Stable identifier of the withheld item.
    pub item_id: String,
    /// Why this state is withheld (e.g., `"private_branch_speculative"`, `"principal_scope"`).
    pub reason: String,
    /// Priced hydration handle allowing authorized recovery without leaking bytes now.
    pub recovery_handle_id: String,
}

/// Faithful representation of a redacted field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RedactedFieldReceipt {
    /// Logical field path redacted.
    pub field_path: String,
    /// Policy / privacy rule identifier causing redaction.
    pub policy_rule: String,
    /// Whether the redaction is principal-scoped (re-hydratable under elevated grant).
    pub principal_scoped: bool,
}

/// Lease record (session lease or work-claim lease).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseRecord {
    /// Unique lease identifier.
    pub lease_id: String,
    /// Principal holding this lease.
    pub holder_principal: String,
    /// Lease kind (`"session"` or `"work_claim"`).
    pub kind: String,
    /// Monotonic fencing epoch.
    pub fence_epoch: u64,
    /// Expiration timestamp in nanoseconds on the deployment evidence/runtime clock.
    pub expires_at_ns: i128,
    /// Whether this lease claims to confer effect authority (MUST be `false` for work claims!).
    pub grants_effect_authority: bool,
}

/// Explicit contradiction preserved across orientation and handoff.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContradictionRecord {
    /// Stable contradiction identifier.
    pub contradiction_id: String,
    /// First competing claim / hypothesis ID.
    pub claim_a: String,
    /// Second competing claim / hypothesis ID.
    pub claim_b: String,
    /// Whether this contradiction is decision-critical and non-coalescable.
    pub critical: bool,
}

/// Explicit indeterminate effect record (e.g., lost provider ACK in `NS-14` / `FSS-240`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndeterminateEffectRecord {
    /// Stable effect identifier.
    pub effect_id: String,
    /// Whether an outbound request may have crossed a boundary without acknowledgment.
    pub lost_ack: bool,
    /// Total dispatch attempts recorded (MUST be <= 1 when `lost_ack == true`!).
    pub dispatch_attempts: u32,
    /// Whether only owner reconciliation (never automatic retry) is admissible.
    pub reconcile_only: bool,
    /// Whether an explicit owner attestation has reconciled this effect.
    pub owner_attested: bool,
}

/// Pending local spool archive obligation whose root has not yet been published.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingArchiveObligation {
    /// Stable obligation identifier.
    pub obligation_id: String,
    /// Number of child blobs staged before interruption.
    pub staged_children: u32,
    /// Whether the root has been published yet (`false` while interrupted/pending).
    pub root_published: bool,
}

/// Priced evidence-hydration or recovery handle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PricedRecoveryHandle {
    /// Stable handle identifier.
    pub handle_id: String,
    /// Marginal token cost to hydrate/recover.
    pub token_cost: u64,
    /// Estimated latency in milliseconds.
    pub latency_ms: u64,
    /// Exact capability required for hydration/recovery.
    pub required_capability: String,
}

/// Record of an attempted or committed branch write for concurrent-writer fencing verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriterCommitRecord {
    /// Principal / writer identifier.
    pub writer_id: String,
    /// Fencing epoch asserted by this writer.
    pub fence_epoch: u64,
    /// Lease identifier used by this writer.
    pub lease_id: String,
    /// Canonical commit digest.
    pub commit_digest: ContentDigest,
    /// Whether this writer was authorized and committed as the single fenced owner.
    pub authorized: bool,
}

/// Explicit upstream blocker separating unsupported/pending upstream prerequisites from failed joins.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExplicitScenarioBlocker {
    /// Stable blocker identifier.
    pub blocker_id: String,
    /// Owning upstream bead (e.g., `"FSS-199"`, `"FSS-240"`, `"RC-29"`).
    pub owning_bead: String,
    /// Human-readable factual blocker explanation (no secret bytes).
    pub reason: String,
    /// Priced recovery handle explaining what resolves this blocker.
    pub priced_recovery: PricedRecoveryHandle,
}

/// Bounded agent view projection snapshot carried inside a scenario handoff.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionSnapshot {
    /// View ID (`AVIEW-001`..`AVIEW-008`).
    pub view_id: String,
    /// Principal for whom this projection was rendered.
    pub principal_id: String,
    /// Present section names (must cover every `requiredSections` in `agent_views.json`).
    pub sections: BTreeSet<String>,
    /// Measured/estimated token count (must be `<= maximumTokens` in `agent_views.json`).
    pub estimated_tokens: u64,
    /// Contradiction IDs surfaced in this projection.
    pub surfaced_contradictions: BTreeSet<String>,
    /// Indeterminate effect IDs surfaced in this projection.
    pub surfaced_indeterminate_effects: BTreeSet<String>,
    /// Pending archive obligation IDs surfaced in this projection.
    pub surfaced_pending_obligations: BTreeSet<String>,
    /// Critical warnings surfaced in this projection.
    pub surfaced_warnings: BTreeSet<String>,
    /// Unknowns surfaced in this projection.
    pub surfaced_unknowns: BTreeSet<String>,
    /// Explicit redaction receipts.
    pub redactions: Vec<RedactedFieldReceipt>,
    /// Explicit withheld private states.
    pub withheld_private_state: Vec<WithheldPrivateState>,
    /// Priced recovery / hydration handles.
    pub recovery_handles: Vec<PricedRecoveryHandle>,
    /// Canonical decision digest (MUST match across principals!).
    pub canonical_decision_digest: ContentDigest,
    /// Semantic compression receipt digest.
    pub compression_receipt_digest: ContentDigest,
}

/// Complete scenario receipt bundle published root-last on disk for cold verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScenarioReceiptBundle {
    /// Canonical North Star ID (`NS-1`..`NS-15`).
    pub scenario_id: String,
    /// Legacy plan heading alias (`NS-9` for both `NS-9` and `NS-14`, `NS-10` for `NS-10` and `NS-15`).
    pub legacy_alias: String,
    /// Exact scenario heading title.
    pub title: String,
    /// SHA-256 title digest (`"sha256:..."`) when collided or canonical.
    pub title_digest: String,
    /// Distinct timeline branch identifier (never shared across scenarios).
    pub branch_id: String,
    /// Distinct mission session identifier.
    pub session_id: String,
    /// Principal that produced this bundle.
    pub producer_principal: String,
    /// Immutable fixture digest unique to this scenario.
    pub fixture_digest: ContentDigest,
    /// Exact 5-generation provenance tuple.
    pub generations: GenerationTuple,
    /// Strictly ordered `EvidenceDeltaBatch` ancestry chain.
    pub batch_ancestry: Vec<BatchAncestryNode>,
    /// Registered `AOP-001`..`AOP-014` operations exercised in this scenario.
    pub invoked_operations: Vec<String>,
    /// Capabilities carried in the handoff capsule (MUST contain ZERO effectful capabilities!).
    pub handoff_capabilities: BTreeSet<String>,
    /// Active session and work-claim leases.
    pub leases: Vec<LeaseRecord>,
    /// Canonical contradictions present at the anchor.
    pub contradictions: Vec<ContradictionRecord>,
    /// Canonical indeterminate effects present at the anchor.
    pub indeterminate_effects: Vec<IndeterminateEffectRecord>,
    /// Canonical pending archive obligations present at the anchor.
    pub pending_archive_obligations: Vec<PendingArchiveObligation>,
    /// Non-coalescable critical warnings.
    pub critical_warnings: Vec<String>,
    /// Explicit unknowns / coverage gaps.
    pub unknowns: Vec<String>,
    /// Writer commit records across branches (at most 1 authorized commit, zero fence collisions).
    pub writer_commits: Vec<WriterCommitRecord>,
    /// Whether any step consulted a private cache or conversational-only context (MUST be `false`).
    pub consults_private_cache_or_conversation: bool,
    /// Bounded view projections keyed by `AVIEW-001`..`AVIEW-008`.
    pub projections: BTreeMap<String, ProjectionSnapshot>,
    /// Canonical decision digest derived solely from canonical evidence + generations.
    pub canonical_decision_digest: ContentDigest,
    /// Optional honest upstream blocker (`FSS-199`, `FSS-240`, `RC-29`), kept distinct from failed joins.
    pub upstream_blocker: Option<ExplicitScenarioBlocker>,
}

impl ScenarioReceiptBundle {
    /// Canonical binary encoding of the bundle payload (stored as content-addressed child in
    /// `LocalRootPublisher` so the cold reader reconstructs everything exclusively from disk).
    #[must_use]
    pub fn encode_canonical_bytes(&self) -> Vec<u8> {
        let mut enc = CanonicalEncoder::new();
        enc.text(SCENARIO_RECEIPT_INTERNAL_TAG);
        enc.text(&self.scenario_id);
        enc.text(&self.legacy_alias);
        enc.text(&self.title);
        enc.text(&self.title_digest);
        enc.text(&self.branch_id);
        enc.text(&self.session_id);
        enc.text(&self.producer_principal);
        self.fixture_digest.encode_canonical(&mut enc);

        enc.text(&self.generations.source_generation);
        enc.text(&self.generations.model_generation);
        enc.text(&self.generations.pose_generation);
        enc.text(&self.generations.policy_generation);
        enc.text(&self.generations.grant_generation);

        enc.u64(self.batch_ancestry.len() as u64);
        for b in &self.batch_ancestry {
            enc.u64(b.sequence);
            enc.text(&b.batch_id);
            b.parent_batch_digest.encode_canonical(&mut enc);
            b.payload_digest.encode_canonical(&mut enc);
            b.batch_digest.encode_canonical(&mut enc);
        }

        enc.u64(self.invoked_operations.len() as u64);
        for op in &self.invoked_operations {
            enc.text(op);
        }

        enc.u64(self.handoff_capabilities.len() as u64);
        for cap in &self.handoff_capabilities {
            enc.text(cap);
        }

        enc.u64(self.leases.len() as u64);
        for l in &self.leases {
            enc.text(&l.lease_id);
            enc.text(&l.holder_principal);
            enc.text(&l.kind);
            enc.u64(l.fence_epoch);
            enc.i128(l.expires_at_ns);
            enc.bool(l.grants_effect_authority);
        }

        enc.u64(self.contradictions.len() as u64);
        for c in &self.contradictions {
            enc.text(&c.contradiction_id);
            enc.text(&c.claim_a);
            enc.text(&c.claim_b);
            enc.bool(c.critical);
        }

        enc.u64(self.indeterminate_effects.len() as u64);
        for eff in &self.indeterminate_effects {
            enc.text(&eff.effect_id);
            enc.bool(eff.lost_ack);
            enc.u64(u64::from(eff.dispatch_attempts));
            enc.bool(eff.reconcile_only);
            enc.bool(eff.owner_attested);
        }

        enc.u64(self.pending_archive_obligations.len() as u64);
        for obl in &self.pending_archive_obligations {
            enc.text(&obl.obligation_id);
            enc.u64(u64::from(obl.staged_children));
            enc.bool(obl.root_published);
        }

        enc.u64(self.critical_warnings.len() as u64);
        for w in &self.critical_warnings {
            enc.text(w);
        }

        enc.u64(self.unknowns.len() as u64);
        for u in &self.unknowns {
            enc.text(u);
        }

        enc.u64(self.writer_commits.len() as u64);
        for wc in &self.writer_commits {
            enc.text(&wc.writer_id);
            enc.u64(wc.fence_epoch);
            enc.text(&wc.lease_id);
            wc.commit_digest.encode_canonical(&mut enc);
            enc.bool(wc.authorized);
        }

        enc.bool(self.consults_private_cache_or_conversation);

        enc.u64(self.projections.len() as u64);
        for (vid, p) in &self.projections {
            enc.text(vid);
            enc.text(&p.view_id);
            enc.text(&p.principal_id);
            write_str_set(&mut enc, &p.sections);
            enc.u64(p.estimated_tokens);
            write_str_set(&mut enc, &p.surfaced_contradictions);
            write_str_set(&mut enc, &p.surfaced_indeterminate_effects);
            write_str_set(&mut enc, &p.surfaced_pending_obligations);
            write_str_set(&mut enc, &p.surfaced_warnings);
            write_str_set(&mut enc, &p.surfaced_unknowns);

            enc.u64(p.redactions.len() as u64);
            for r in &p.redactions {
                enc.text(&r.field_path);
                enc.text(&r.policy_rule);
                enc.bool(r.principal_scoped);
            }
            enc.u64(p.withheld_private_state.len() as u64);
            for w in &p.withheld_private_state {
                enc.text(&w.item_id);
                enc.text(&w.reason);
                enc.text(&w.recovery_handle_id);
            }
            enc.u64(p.recovery_handles.len() as u64);
            for h in &p.recovery_handles {
                enc.text(&h.handle_id);
                enc.u64(h.token_cost);
                enc.u64(h.latency_ms);
                enc.text(&h.required_capability);
            }
            p.canonical_decision_digest.encode_canonical(&mut enc);
            p.compression_receipt_digest.encode_canonical(&mut enc);
        }

        self.canonical_decision_digest.encode_canonical(&mut enc);

        match &self.upstream_blocker {
            None => enc.bool(false),
            Some(b) => {
                enc.bool(true);
                enc.text(&b.blocker_id);
                enc.text(&b.owning_bead);
                enc.text(&b.reason);
                enc.text(&b.priced_recovery.handle_id);
                enc.u64(b.priced_recovery.token_cost);
                enc.u64(b.priced_recovery.latency_ms);
                enc.text(&b.priced_recovery.required_capability);
            }
        }

        enc.finish()
    }

    /// Decode a bundle exclusively from verified on-disk bytes.
    pub fn decode_canonical_bytes(bytes: &[u8]) -> Result<Self, ScenarioVerifyError> {
        let mut dec = CanonicalDecoder::new(bytes);
        let tag = dec_str(&mut dec, "tag")?;
        if tag != SCENARIO_RECEIPT_INTERNAL_TAG {
            return Err(ScenarioVerifyError::wire("unexpected scenario bundle tag"));
        }
        let scenario_id = dec_str(&mut dec, "scenario_id")?;
        let legacy_alias = dec_str(&mut dec, "legacy_alias")?;
        let title = dec_str(&mut dec, "title")?;
        let title_digest = dec_str(&mut dec, "title_digest")?;
        let branch_id = dec_str(&mut dec, "branch_id")?;
        let session_id = dec_str(&mut dec, "session_id")?;
        let producer_principal = dec_str(&mut dec, "producer_principal")?;
        let fixture_digest = dec_digest(&mut dec, "fixture_digest")?;

        let generations = GenerationTuple {
            source_generation: dec_str(&mut dec, "source_generation")?,
            model_generation: dec_str(&mut dec, "model_generation")?,
            pose_generation: dec_str(&mut dec, "pose_generation")?,
            policy_generation: dec_str(&mut dec, "policy_generation")?,
            grant_generation: dec_str(&mut dec, "grant_generation")?,
        };

        let batch_len = dec_len(&mut dec, "batch_ancestry", 128)?;
        let mut batch_ancestry = Vec::with_capacity(batch_len);
        for _ in 0..batch_len {
            batch_ancestry.push(BatchAncestryNode {
                sequence: dec_u64(&mut dec, "sequence")?,
                batch_id: dec_str(&mut dec, "batch_id")?,
                parent_batch_digest: dec_digest(&mut dec, "parent_batch_digest")?,
                payload_digest: dec_digest(&mut dec, "payload_digest")?,
                batch_digest: dec_digest(&mut dec, "batch_digest")?,
            });
        }

        let op_len = dec_len(&mut dec, "invoked_operations", 64)?;
        let mut invoked_operations = Vec::with_capacity(op_len);
        for _ in 0..op_len {
            invoked_operations.push(dec_str(&mut dec, "op")?);
        }

        let cap_len = dec_len(&mut dec, "handoff_capabilities", 64)?;
        let mut handoff_capabilities = BTreeSet::new();
        for _ in 0..cap_len {
            handoff_capabilities.insert(dec_str(&mut dec, "cap")?);
        }

        let lease_len = dec_len(&mut dec, "leases", 64)?;
        let mut leases = Vec::with_capacity(lease_len);
        for _ in 0..lease_len {
            leases.push(LeaseRecord {
                lease_id: dec_str(&mut dec, "lease_id")?,
                holder_principal: dec_str(&mut dec, "holder_principal")?,
                kind: dec_str(&mut dec, "kind")?,
                fence_epoch: dec_u64(&mut dec, "fence_epoch")?,
                expires_at_ns: dec_i128(&mut dec, "expires_at_ns")?,
                grants_effect_authority: dec_bool(&mut dec, "grants_effect_authority")?,
            });
        }

        let contr_len = dec_len(&mut dec, "contradictions", 64)?;
        let mut contradictions = Vec::with_capacity(contr_len);
        for _ in 0..contr_len {
            contradictions.push(ContradictionRecord {
                contradiction_id: dec_str(&mut dec, "contradiction_id")?,
                claim_a: dec_str(&mut dec, "claim_a")?,
                claim_b: dec_str(&mut dec, "claim_b")?,
                critical: dec_bool(&mut dec, "critical")?,
            });
        }

        let eff_len = dec_len(&mut dec, "indeterminate_effects", 64)?;
        let mut indeterminate_effects = Vec::with_capacity(eff_len);
        for _ in 0..eff_len {
            indeterminate_effects.push(IndeterminateEffectRecord {
                effect_id: dec_str(&mut dec, "effect_id")?,
                lost_ack: dec_bool(&mut dec, "lost_ack")?,
                dispatch_attempts: u32::try_from(dec_u64(&mut dec, "dispatch_attempts")?)
                    .map_err(|_| ScenarioVerifyError::wire("dispatch_attempts overflow"))?,
                reconcile_only: dec_bool(&mut dec, "reconcile_only")?,
                owner_attested: dec_bool(&mut dec, "owner_attested")?,
            });
        }

        let obl_len = dec_len(&mut dec, "pending_archive_obligations", 64)?;
        let mut pending_archive_obligations = Vec::with_capacity(obl_len);
        for _ in 0..obl_len {
            pending_archive_obligations.push(PendingArchiveObligation {
                obligation_id: dec_str(&mut dec, "obligation_id")?,
                staged_children: u32::try_from(dec_u64(&mut dec, "staged_children")?)
                    .map_err(|_| ScenarioVerifyError::wire("staged_children overflow"))?,
                root_published: dec_bool(&mut dec, "root_published")?,
            });
        }

        let warn_len = dec_len(&mut dec, "critical_warnings", 64)?;
        let mut critical_warnings = Vec::with_capacity(warn_len);
        for _ in 0..warn_len {
            critical_warnings.push(dec_str(&mut dec, "warning")?);
        }

        let unk_len = dec_len(&mut dec, "unknowns", 64)?;
        let mut unknowns = Vec::with_capacity(unk_len);
        for _ in 0..unk_len {
            unknowns.push(dec_str(&mut dec, "unknown")?);
        }

        let wc_len = dec_len(&mut dec, "writer_commits", 64)?;
        let mut writer_commits = Vec::with_capacity(wc_len);
        for _ in 0..wc_len {
            writer_commits.push(WriterCommitRecord {
                writer_id: dec_str(&mut dec, "writer_id")?,
                fence_epoch: dec_u64(&mut dec, "fence_epoch")?,
                lease_id: dec_str(&mut dec, "lease_id")?,
                commit_digest: dec_digest(&mut dec, "commit_digest")?,
                authorized: dec_bool(&mut dec, "authorized")?,
            });
        }

        let consults_private_cache_or_conversation =
            dec_bool(&mut dec, "consults_private_cache_or_conversation")?;

        let proj_len = dec_len(&mut dec, "projections", 32)?;
        let mut projections = BTreeMap::new();
        for _ in 0..proj_len {
            let vid_key = dec_str(&mut dec, "vid_key")?;
            let view_id = dec_str(&mut dec, "view_id")?;
            let principal_id = dec_str(&mut dec, "principal_id")?;
            let sections = read_str_set(&mut dec, "sections")?;
            let estimated_tokens = dec_u64(&mut dec, "estimated_tokens")?;
            let surfaced_contradictions = read_str_set(&mut dec, "surfaced_contradictions")?;
            let surfaced_indeterminate_effects =
                read_str_set(&mut dec, "surfaced_indeterminate_effects")?;
            let surfaced_pending_obligations =
                read_str_set(&mut dec, "surfaced_pending_obligations")?;
            let surfaced_warnings = read_str_set(&mut dec, "surfaced_warnings")?;
            let surfaced_unknowns = read_str_set(&mut dec, "surfaced_unknowns")?;

            let red_len = dec_len(&mut dec, "redactions", 64)?;
            let mut redactions = Vec::with_capacity(red_len);
            for _ in 0..red_len {
                redactions.push(RedactedFieldReceipt {
                    field_path: dec_str(&mut dec, "field_path")?,
                    policy_rule: dec_str(&mut dec, "policy_rule")?,
                    principal_scoped: dec_bool(&mut dec, "principal_scoped")?,
                });
            }

            let wh_len = dec_len(&mut dec, "withheld_private_state", 64)?;
            let mut withheld_private_state = Vec::with_capacity(wh_len);
            for _ in 0..wh_len {
                withheld_private_state.push(WithheldPrivateState {
                    item_id: dec_str(&mut dec, "item_id")?,
                    reason: dec_str(&mut dec, "reason")?,
                    recovery_handle_id: dec_str(&mut dec, "recovery_handle_id")?,
                });
            }

            let rh_len = dec_len(&mut dec, "recovery_handles", 64)?;
            let mut recovery_handles = Vec::with_capacity(rh_len);
            for _ in 0..rh_len {
                recovery_handles.push(PricedRecoveryHandle {
                    handle_id: dec_str(&mut dec, "handle_id")?,
                    token_cost: dec_u64(&mut dec, "token_cost")?,
                    latency_ms: dec_u64(&mut dec, "latency_ms")?,
                    required_capability: dec_str(&mut dec, "required_capability")?,
                });
            }

            let canonical_decision_digest = dec_digest(&mut dec, "proj_decision_digest")?;
            let compression_receipt_digest = dec_digest(&mut dec, "compression_receipt_digest")?;
            projections.insert(
                vid_key,
                ProjectionSnapshot {
                    view_id,
                    principal_id,
                    sections,
                    estimated_tokens,
                    surfaced_contradictions,
                    surfaced_indeterminate_effects,
                    surfaced_pending_obligations,
                    surfaced_warnings,
                    surfaced_unknowns,
                    redactions,
                    withheld_private_state,
                    recovery_handles,
                    canonical_decision_digest,
                    compression_receipt_digest,
                },
            );
        }

        let canonical_decision_digest = dec_digest(&mut dec, "canonical_decision_digest")?;

        let has_blocker = dec_bool(&mut dec, "has_blocker")?;
        let upstream_blocker = if has_blocker {
            Some(ExplicitScenarioBlocker {
                blocker_id: dec_str(&mut dec, "blocker_id")?,
                owning_bead: dec_str(&mut dec, "owning_bead")?,
                reason: dec_str(&mut dec, "reason")?,
                priced_recovery: PricedRecoveryHandle {
                    handle_id: dec_str(&mut dec, "blocker_handle_id")?,
                    token_cost: dec_u64(&mut dec, "blocker_token_cost")?,
                    latency_ms: dec_u64(&mut dec, "blocker_latency_ms")?,
                    required_capability: dec_str(&mut dec, "blocker_capability")?,
                },
            })
        } else {
            None
        };

        dec.ensure_finished()
            .map_err(|e| ScenarioVerifyError::wire(format!("trailing bytes: {e}")))?;

        Ok(Self {
            scenario_id,
            legacy_alias,
            title,
            title_digest,
            branch_id,
            session_id,
            producer_principal,
            fixture_digest,
            generations,
            batch_ancestry,
            invoked_operations,
            handoff_capabilities,
            leases,
            contradictions,
            indeterminate_effects,
            pending_archive_obligations,
            critical_warnings,
            unknowns,
            writer_commits,
            consults_private_cache_or_conversation,
            projections,
            canonical_decision_digest,
            upstream_blocker,
        })
    }

    /// Re-render a projection for an independent cold consumer principal:
    /// canonical decision digest stays bit-identical, while principal-scoped redactions and
    /// priced recovery handles explicitly explain every projection difference.
    #[must_use]
    pub fn render_for_independent_principal(
        &self,
        reader_principal: &str,
    ) -> BTreeMap<String, ProjectionSnapshot> {
        let mut out = BTreeMap::new();
        for (vid, proj) in &self.projections {
            let mut consumer_proj = proj.clone();
            consumer_proj.principal_id = reader_principal.to_owned();
            if reader_principal != self.producer_principal {
                consumer_proj.redactions.push(RedactedFieldReceipt {
                    field_path: format!("session.{}.principal_private_notes", self.session_id),
                    policy_rule: "POL-PRINCIPAL-SCOPE-001".to_owned(),
                    principal_scoped: true,
                });
                consumer_proj
                    .withheld_private_state
                    .push(WithheldPrivateState {
                        item_id: format!("withheld:{}:{}", self.scenario_id, self.branch_id),
                        reason: "principal_scope_isolation".to_owned(),
                        recovery_handle_id: format!("hydrate:{}:{vid}", self.scenario_id),
                    });
                consumer_proj.recovery_handles.push(PricedRecoveryHandle {
                    handle_id: format!("hydrate:{}:{vid}", self.scenario_id),
                    token_cost: 420,
                    latency_ms: 15,
                    required_capability: "CAP-AGENT-SITUATION-READ-001".to_owned(),
                });
                let mut enc = CanonicalEncoder::new();
                enc.text("fss-internal-consumer-compression-receipt");
                enc.text(&self.scenario_id);
                enc.text(vid);
                enc.text(reader_principal);
                proj.compression_receipt_digest.encode_canonical(&mut enc);
                consumer_proj.compression_receipt_digest = ContentDigest::sha256(&enc.finish());
            }
            out.insert(vid.clone(), consumer_proj);
        }
        out
    }
}

fn write_str_set(enc: &mut CanonicalEncoder, set: &BTreeSet<String>) {
    enc.u64(set.len() as u64);
    for item in set {
        enc.text(item);
    }
}

fn read_str_set(
    dec: &mut CanonicalDecoder<'_>,
    label: &str,
) -> Result<BTreeSet<String>, ScenarioVerifyError> {
    let n = dec_len(dec, label, 128)?;
    let mut out = BTreeSet::new();
    for _ in 0..n {
        out.insert(dec_str(dec, label)?);
    }
    Ok(out)
}

fn dec_str(dec: &mut CanonicalDecoder<'_>, label: &str) -> Result<String, ScenarioVerifyError> {
    dec.text()
        .map(ToOwned::to_owned)
        .map_err(|e| ScenarioVerifyError::wire(format!("decode {label}: {e}")))
}

fn dec_u64(dec: &mut CanonicalDecoder<'_>, label: &str) -> Result<u64, ScenarioVerifyError> {
    dec.u64()
        .map_err(|e| ScenarioVerifyError::wire(format!("decode {label}: {e}")))
}

fn dec_i128(dec: &mut CanonicalDecoder<'_>, label: &str) -> Result<i128, ScenarioVerifyError> {
    dec.i128()
        .map_err(|e| ScenarioVerifyError::wire(format!("decode {label}: {e}")))
}

fn dec_bool(dec: &mut CanonicalDecoder<'_>, label: &str) -> Result<bool, ScenarioVerifyError> {
    dec.bool()
        .map_err(|e| ScenarioVerifyError::wire(format!("decode {label}: {e}")))
}

fn dec_digest(
    dec: &mut CanonicalDecoder<'_>,
    label: &str,
) -> Result<ContentDigest, ScenarioVerifyError> {
    ContentDigest::decode_canonical(dec)
        .map_err(|e| ScenarioVerifyError::wire(format!("decode {label}: {e}")))
}

fn dec_len(
    dec: &mut CanonicalDecoder<'_>,
    label: &str,
    max: usize,
) -> Result<usize, ScenarioVerifyError> {
    let raw = dec_u64(dec, label)?;
    let n = usize::try_from(raw)
        .map_err(|_| ScenarioVerifyError::wire(format!("{label} length overflow")))?;
    if n > max {
        return Err(ScenarioVerifyError::wire(format!(
            "{label} length {n} exceeds bound {max}"
        )));
    }
    Ok(n)
}

/// Receipt returned when publishing a scenario receipt bundle root-last to a local directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishedScenarioRoot {
    /// Canonical scenario identifier.
    pub scenario_id: String,
    /// Distinct timeline branch identifier.
    pub branch_id: String,
    /// Local publication slot name.
    pub slot_name: String,
    /// Published `LocalRootPublisher` root digest (manifest digest).
    pub published_root_digest: ContentDigest,
    /// Content digest of the serialized `ScenarioReceiptBundle` child object.
    pub bundle_child_digest: ContentDigest,
    /// Content digest of the exact head `BatchAncestryNode` metadata blob.
    pub head_batch_digest: ContentDigest,
}

/// Explicit bounds for local scenario root publication and cold audit.
#[must_use]
pub fn scenario_publication_limits() -> LocalPublicationLimits {
    LocalPublicationLimits::new(4_096, 64, 64, 131_072, SpoolLimits::default())
}

/// Publish a `ScenarioReceiptBundle` root-last via `LocalRootPublisher` into `publish_dir`.
///
/// Children (serialized bundle + head-batch anchor blob) are staged and verified first, and the
/// `ObjectManifest` root record is atomically renamed into place last.
pub fn publish_scenario_root(
    publish_dir: &Path,
    bundle: &ScenarioReceiptBundle,
) -> Result<PublishedScenarioRoot, ScenarioVerifyError> {
    if bundle.batch_ancestry.is_empty() {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_ANCESTRY,
            "cannot publish scenario with empty batch ancestry",
        ));
    }
    let head = &bundle.batch_ancestry[bundle.batch_ancestry.len() - 1];
    let mut publisher = LocalRootPublisher::open(publish_dir, scenario_publication_limits())
        .map_err(|e| ScenarioVerifyError::publication(format!("open publisher: {e}")))?;

    let bundle_bytes = bundle.encode_canonical_bytes();
    let bundle_child_digest = publisher
        .stage_object(&bundle_bytes)
        .map_err(|e| ScenarioVerifyError::publication(format!("stage bundle child: {e}")))?;

    let head_meta = format!(
        "scenario={};branch={};session={};head_seq={};head_batch={};gen={}",
        bundle.scenario_id,
        bundle.branch_id,
        bundle.session_id,
        head.sequence,
        head.batch_digest.to_text(),
        bundle.generations.canonical_digest().to_text(),
    )
    .into_bytes();
    let head_meta_digest = publisher
        .stage_object(&head_meta)
        .map_err(|e| ScenarioVerifyError::publication(format!("stage head metadata: {e}")))?;

    let manifest = ObjectManifest::new(
        "scenario_receipt_bundle",
        vec![bundle_child_digest],
        Some(head_meta_digest),
    )
    .map_err(|e| ScenarioVerifyError::publication(format!("build manifest: {e}")))?;

    let slot_text = format!(
        "scenario-{}-{}",
        bundle.scenario_id.to_ascii_lowercase(),
        bundle.branch_id.replace([':', '/'], "-"),
    );
    let slot = SlotName::parse(&slot_text)
        .map_err(|e| ScenarioVerifyError::publication(format!("slot name `{slot_text}`: {e}")))?;
    let receipt = publisher
        .publish(&slot, &manifest)
        .map_err(|e| ScenarioVerifyError::publication(format!("publish root last: {e}")))?;

    Ok(PublishedScenarioRoot {
        scenario_id: bundle.scenario_id.clone(),
        branch_id: bundle.branch_id.clone(),
        slot_name: slot_text,
        published_root_digest: receipt.root,
        bundle_child_digest,
        head_batch_digest: head.batch_digest,
    })
}

/// Expected contract anchor supplied independently by the cold auditor to prevent silent root swaps.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpectedScenarioAnchor {
    /// Expected canonical scenario ID (`NS-1`..`NS-15`).
    pub scenario_id: String,
    /// Expected distinct branch ID.
    pub branch_id: String,
    /// Expected session ID.
    pub session_id: String,
    /// Expected immutable fixture digest.
    pub fixture_digest: ContentDigest,
    /// Expected 5-generation tuple.
    pub expected_generations: GenerationTuple,
    /// Expected published `LocalRootPublisher` root digest.
    pub expected_root_digest: ContentDigest,
    /// Expected canonical contradiction IDs that MUST survive handoff/projection.
    pub expected_contradictions: BTreeSet<String>,
    /// Expected indeterminate effect IDs that MUST survive handoff/projection.
    pub expected_indeterminate_effects: BTreeSet<String>,
    /// Expected pending archive obligation IDs that MUST survive handoff/projection.
    pub expected_pending_obligations: BTreeSet<String>,
}

/// Explicit cold-host execution context (explicit principal, clock, cache, budget, `Cx` cancel).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ColdVerifyContext {
    /// Independent reader principal (must differ from producer when checking cross-principal parity).
    pub reader_principal: String,
    /// Explicit verification clock timestamp in nanoseconds.
    pub now_ns: i128,
    /// Bounded work units permitted for one verification pass.
    pub max_work_units: u64,
    /// Cooperative cancellation flag (models explicit `Cx` cancel boundary).
    pub cancelled: bool,
    /// Optional stage name at which cooperative cancellation fires.
    pub cancel_at_stage: Option<String>,
    /// Number of warm/private cache entries present at start (MUST be `0`).
    pub reader_cache_entries: usize,
    /// Whether read-only replay mode is strictly enforced (MUST be `true`).
    pub read_only_mode: bool,
    /// Whether cross-principal isolation is required (`reader_principal != producer_principal`).
    pub require_distinct_principal: bool,
}

impl ColdVerifyContext {
    /// Standard cold-host auditor context with empty cache, read-only mode, and distinct principal.
    #[must_use]
    pub fn cold_auditor(reader_principal: impl Into<String>, now_ns: i128) -> Self {
        Self {
            reader_principal: reader_principal.into(),
            now_ns,
            max_work_units: 256,
            cancelled: false,
            cancel_at_stage: None,
            reader_cache_entries: 0,
            read_only_mode: true,
            require_distinct_principal: true,
        }
    }
}

/// Disposition returned by the cold-host verifier (separating verified, blocked, and refused).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScenarioDisposition {
    /// Verified end-to-end on cold host with independent restarted consumer parity.
    Verified,
    /// Verified cold root integrity & refusal invariants, with explicit upstream blocker
    /// (`FSS-199`, `FSS-240`, `RC-29`) honestly separated from a failed join.
    ExplicitlyBlocked {
        /// Stable blocker identifier.
        blocker_id: String,
        /// Owning upstream bead (`FSS-199`, `FSS-240`, or `RC-29`).
        owning_bead: String,
        /// Priced recovery handle resolving this blocker.
        recovery_handle_id: String,
    },
}

/// Explanation of a justified difference between producer and independent cold consumer views.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectionDifferenceJustification {
    /// View ID (`AVIEW-001`..`AVIEW-008`).
    pub view_id: String,
    /// Producer principal.
    pub producer_principal: String,
    /// Independent cold reader principal.
    pub reader_principal: String,
    /// Additional principal-scoped redactions applied for the cold reader.
    pub added_redactions: usize,
    /// Additional withheld private state entries recorded for the cold reader.
    pub added_withheld_items: usize,
    /// Priced recovery handles supplied so the difference is explicit and recoverable.
    pub priced_recovery_handles: Vec<PricedRecoveryHandle>,
}

/// Verified outcome of inspecting one published scenario root on a cold host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ColdScenarioVerification {
    /// Canonical scenario identifier (`NS-1`..`NS-15`).
    pub scenario_id: String,
    /// Legacy alias (`NS-9` / `NS-10` on collided headings).
    pub legacy_alias: String,
    /// Title digest pinned by `stable_id_resolution.json` (or SHA-256 of title).
    pub title_digest: String,
    /// Distinct timeline branch ID.
    pub branch_id: String,
    /// Session ID.
    pub session_id: String,
    /// Verified published root digest on disk.
    pub verified_root_digest: ContentDigest,
    /// Verified head batch digest.
    pub head_batch_digest: ContentDigest,
    /// Verified 5-generation digest.
    pub generations_digest: ContentDigest,
    /// Bit-identical canonical decision digest across producer & independently restarted consumer.
    pub canonical_decision_digest: ContentDigest,
    /// Final disposition (`Verified` vs `ExplicitlyBlocked`).
    pub disposition: ScenarioDisposition,
    /// Registered operations accounted for in this scenario.
    pub operations_verified: Vec<String>,
    /// Registered views verified in this scenario.
    pub views_verified: Vec<String>,
    /// Justified cross-principal projection differences with priced recovery handles.
    pub projection_differences: Vec<ProjectionDifferenceJustification>,
    /// Number of critical warnings preserved identically across replay & restart.
    pub critical_warnings_preserved: usize,
    /// Number of unknowns preserved identically across replay & restart.
    pub unknowns_preserved: usize,
    /// Number of authorized writer commits observed across branches (guaranteed `<= 1`).
    pub authorized_commits: usize,
    /// Work units consumed during bounded verification.
    pub work_units_consumed: u64,
}

/// Structured fail-closed verification error with stable error identity (never leaks secret bytes).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScenarioVerifyError {
    /// Stable error identity (`ERR-SCENARIO-VERIFY-*-001`).
    pub code: &'static str,
    /// Redacted diagnostic explanation.
    pub message: String,
}

impl ScenarioVerifyError {
    /// Construct a typed verification error.
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn registry(msg: impl Into<String>) -> Self {
        Self::new(ERR_SCENARIO_VERIFY_REGISTRY, msg)
    }

    fn wire(msg: impl Into<String>) -> Self {
        Self::new(ERR_SCENARIO_VERIFY_WIRE, msg)
    }

    fn publication(msg: impl Into<String>) -> Self {
        Self::new(ERR_SCENARIO_VERIFY_PUBLICATION, msg)
    }
}

impl fmt::Display for ScenarioVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ScenarioVerifyError {}

/// Verify one published scenario root from disk on a cold host with an empty cache and independent
/// principal, checking every refusal invariant BEFORE accepting the positive or explicitly-blocked
/// disposition.
pub fn verify_published_scenario_cold(
    publish_dir: &Path,
    slot_name: &str,
    expected: &ExpectedScenarioAnchor,
    registries: &ScenarioRegistries,
    ctx: &ColdVerifyContext,
) -> Result<ColdScenarioVerification, ScenarioVerifyError> {
    let mut work_units: u64 = 0;
    let mut step = |stage: &str| -> Result<(), ScenarioVerifyError> {
        if ctx.cancelled || ctx.cancel_at_stage.as_deref() == Some(stage) {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_CANCELLED,
                format!("cooperative cancellation at stage `{stage}`"),
            ));
        }
        work_units = work_units.saturating_add(1);
        if work_units > ctx.max_work_units {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_WORK_BUDGET,
                format!(
                    "work budget exhausted at stage `{stage}` ({work_units} > {})",
                    ctx.max_work_units
                ),
            ));
        }
        Ok(())
    };

    step("cold_preconditions")?;
    if ctx.reader_cache_entries != 0 {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_CACHE,
            format!(
                "cold reader cache must be empty, found {} warm entries",
                ctx.reader_cache_entries
            ),
        ));
    }
    if !ctx.read_only_mode {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_READONLY,
            "cold verifier requires strictly read-only mode",
        ));
    }

    step("cold_disk_inspect")?;
    let limits = scenario_publication_limits();
    let insp = inspect(publish_dir, limits)
        .map_err(|e| ScenarioVerifyError::publication(format!("cold inspect failed: {e}")))?;
    if !insp.report.broken_roots.is_empty() {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_SWAPPED_ROOT,
            format!(
                "cold publication directory contains {} broken root(s)",
                insp.report.broken_roots.len()
            ),
        ));
    }

    let visible = insp
        .report
        .roots
        .iter()
        .find(|r| r.slot.as_str() == slot_name)
        .ok_or_else(|| {
            ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_SWAPPED_ROOT,
                format!("published root slot `{slot_name}` not visible on cold disk"),
            )
        })?;

    if visible.root != expected.expected_root_digest {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_SWAPPED_ROOT,
            format!(
                "published root digest mismatch for slot `{slot_name}`: expected {}, observed {}",
                expected.expected_root_digest.to_text(),
                visible.root.to_text()
            ),
        ));
    }

    step("cold_custody_audit")?;
    let audit = audit_local_roots(
        &HostSpoolIo,
        publish_dir,
        &[visible.root],
        &BTreeMap::new(),
        CustodyAuditLimits::default(),
        &|| false,
    )
    .map_err(|e| ScenarioVerifyError::publication(format!("cold custody audit failed: {e}")))?;
    if !audit.all_verified() || !audit.manifest_expansion_complete() {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_SWAPPED_ROOT,
            "cold custody audit failed to verify complete scenario root closure",
        ));
    }

    step("cold_read_verified")?;
    let _slot = SlotName::parse(slot_name).map_err(|e| {
        ScenarioVerifyError::publication(format!("invalid slot `{slot_name}`: {e}"))
    })?;
    let manifest_bytes = read_verified(publish_dir, visible.root, 2 * 1024 * 1024)
        .map_err(|e| ScenarioVerifyError::publication(format!("cold read manifest failed: {e}")))?;
    let manifest = ObjectManifest::from_canonical_bytes(&manifest_bytes)
        .map_err(|e| ScenarioVerifyError::wire(format!("decode published manifest: {e}")))?;
    let meta_digest = manifest.metadata_digest();
    if let Some(md) = meta_digest {
        let _ = read_verified(publish_dir, md, 64 * 1024).map_err(|e| {
            ScenarioVerifyError::publication(format!("cold read metadata failed: {e}"))
        })?;
    }
    let child_digest = manifest
        .children()
        .iter()
        .copied()
        .find(|d| Some(*d) != meta_digest)
        .ok_or_else(|| {
            ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_SWAPPED_ROOT,
                "published manifest missing scenario receipt child object",
            )
        })?;
    let child_bytes = read_verified(publish_dir, child_digest, 2 * 1024 * 1024)
        .map_err(|e| ScenarioVerifyError::publication(format!("cold read child failed: {e}")))?;
    let bundle = ScenarioReceiptBundle::decode_canonical_bytes(&child_bytes)?;

    let mut result =
        verify_bundle_invariants(&bundle, expected, registries, ctx, visible.root, &mut step)?;
    result.work_units_consumed = work_units;
    Ok(result)
}

/// Pure invariant verification engine shared by cold on-disk reads and adversarial unit mutations.
pub fn verify_bundle_invariants<F>(
    bundle: &ScenarioReceiptBundle,
    expected: &ExpectedScenarioAnchor,
    registries: &ScenarioRegistries,
    ctx: &ColdVerifyContext,
    verified_root_digest: ContentDigest,
    step: &mut F,
) -> Result<ColdScenarioVerification, ScenarioVerifyError>
where
    F: FnMut(&str) -> Result<(), ScenarioVerifyError>,
{
    step("private_context_check")?;
    if bundle.consults_private_cache_or_conversation {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_PRIVATE_CTX,
            "scenario receipt consulted private cache or conversational context",
        ));
    }

    step("scenario_identity_and_collision_check")?;
    if !registries
        .north_star_ids
        .iter()
        .any(|id| id == &bundle.scenario_id)
    {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_TIMELINE_MERGE,
            format!("unregistered scenario id `{}`", bundle.scenario_id),
        ));
    }
    if bundle.scenario_id != expected.scenario_id
        || bundle.branch_id != expected.branch_id
        || bundle.session_id != expected.session_id
        || bundle.fixture_digest != expected.fixture_digest
    {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_SWAPPED_ROOT,
            format!(
                "spliced/swapped bundle: expected ({}, {}, {}), observed ({}, {}, {})",
                expected.scenario_id,
                expected.branch_id,
                expected.session_id,
                bundle.scenario_id,
                bundle.branch_id,
                bundle.session_id
            ),
        ));
    }
    // Enforce exact collision resolution for NS-9, NS-10, NS-14, NS-15 so incompatible timelines
    // sharing a legacy heading ID can NEVER be merged or swapped!
    if let Some(res) = registries.collision_resolutions.get(&bundle.scenario_id) {
        if bundle.legacy_alias != res.legacy_id
            || bundle.title != res.title
            || bundle.title_digest != res.title_digest
        {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_TIMELINE_MERGE,
                format!(
                    "incompatible legacy-collision resolution for `{}` (expected alias `{}`, title `{}`)",
                    bundle.scenario_id, res.legacy_id, res.title
                ),
            ));
        }
    } else if bundle.legacy_alias != bundle.scenario_id {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_TIMELINE_MERGE,
            format!(
                "unexpected legacy alias `{}` for non-collided scenario `{}`",
                bundle.legacy_alias, bundle.scenario_id
            ),
        ));
    }

    step("generation_join_check")?;
    if bundle.generations != expected.expected_generations {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_GENERATION,
            format!(
                "5-generation provenance mismatch for `{}` (expected {}, observed {})",
                bundle.scenario_id,
                expected.expected_generations.canonical_digest().to_text(),
                bundle.generations.canonical_digest().to_text(),
            ),
        ));
    }

    step("batch_ancestry_check")?;
    if bundle.batch_ancestry.is_empty() {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_ANCESTRY,
            "empty ordered batch ancestry",
        ));
    }
    let mut expected_parent =
        BatchAncestryNode::genesis_parent(&bundle.scenario_id, &bundle.branch_id);
    for (idx, node) in bundle.batch_ancestry.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if node.sequence != expected_seq {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_ANCESTRY,
                format!(
                    "non-monotonic batch sequence: expected {expected_seq}, got {}",
                    node.sequence
                ),
            ));
        }
        if node.parent_batch_digest != expected_parent {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_ANCESTRY,
                format!(
                    "broken batch parent link at seq {} (`{}`)",
                    node.sequence, node.batch_id
                ),
            ));
        }
        let recomputed = BatchAncestryNode::compute_digest(
            &bundle.scenario_id,
            &bundle.branch_id,
            node.sequence,
            &node.batch_id,
            node.parent_batch_digest,
            &bundle.generations,
            node.payload_digest,
        );
        if node.batch_digest != recomputed {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_ANCESTRY,
                format!(
                    "batch digest tamper/splice detected at seq {} (`{}`)",
                    node.sequence, node.batch_id
                ),
            ));
        }
        expected_parent = node.batch_digest;
    }
    let head_batch_digest = expected_parent;

    step("effect_authority_boundary_check")?;
    for cap in &bundle.handoff_capabilities {
        if registries.effectful_capabilities.contains(cap) {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_EFFECT_AUTH,
                format!("effect capability `{cap}` MUST NOT travel with a handoff"),
            ));
        }
    }

    step("lease_and_work_claim_check")?;
    let mut valid_lease_epochs: BTreeMap<&str, u64> = BTreeMap::new();
    for lease in &bundle.leases {
        if lease.kind == "work_claim" && lease.grants_effect_authority {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_EFFECT_AUTH,
                format!(
                    "work claim `{}` falsely asserts effect authority",
                    lease.lease_id
                ),
            ));
        }
        if lease.expires_at_ns <= ctx.now_ns {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_EXPIRED_LEASE,
                format!(
                    "lease `{}` expired at {} <= now {}",
                    lease.lease_id, lease.expires_at_ns, ctx.now_ns
                ),
            ));
        }
        valid_lease_epochs.insert(lease.lease_id.as_str(), lease.fence_epoch);
    }

    step("writer_fencing_check")?;
    let mut authorized_commits: usize = 0;
    let mut seen_epochs: BTreeSet<u64> = BTreeSet::new();
    for wc in &bundle.writer_commits {
        let Some(&lease_epoch) = valid_lease_epochs.get(wc.lease_id.as_str()) else {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_WRITER_RACE,
                format!(
                    "writer `{}` references missing/invalid lease `{}`",
                    wc.writer_id, wc.lease_id
                ),
            ));
        };
        if wc.fence_epoch != lease_epoch {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_WRITER_RACE,
                format!(
                    "writer `{}` fence epoch {} != lease epoch {}",
                    wc.writer_id, wc.fence_epoch, lease_epoch
                ),
            ));
        }
        if !seen_epochs.insert(wc.fence_epoch) {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_WRITER_RACE,
                format!(
                    "concurrent writer race detected on shared fence epoch {}",
                    wc.fence_epoch
                ),
            ));
        }
        if wc.authorized {
            authorized_commits = authorized_commits.saturating_add(1);
        }
    }
    if authorized_commits > 1 {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_WRITER_RACE,
            format!(
                "more than one authorized commit ({authorized_commits}) across racing writers on branch `{}`",
                bundle.branch_id
            ),
        ));
    }

    step("lost_ack_no_retry_check")?;
    for eff in &bundle.indeterminate_effects {
        if eff.lost_ack {
            if eff.dispatch_attempts > 1 {
                return Err(ScenarioVerifyError::new(
                    ERR_SCENARIO_VERIFY_LOST_ACK_RETRY,
                    format!(
                        "forbidden second dispatch ({}) after lost acknowledgment on effect `{}`",
                        eff.dispatch_attempts, eff.effect_id
                    ),
                ));
            }
            if !eff.reconcile_only {
                return Err(ScenarioVerifyError::new(
                    ERR_SCENARIO_VERIFY_LOST_ACK_RETRY,
                    format!(
                        "indeterminate effect `{}` with lost_ack must enforce reconcile_only",
                        eff.effect_id
                    ),
                ));
            }
        }
    }

    step("operations_and_views_check")?;
    if bundle.invoked_operations.is_empty() {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_VIEW_BUDGET,
            "scenario receipt declares zero agent operations",
        ));
    }
    for op_id in &bundle.invoked_operations {
        if !registries.operations.contains_key(op_id) {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_VIEW_BUDGET,
                format!("unregistered agent operation `{op_id}`"),
            ));
        }
    }
    if bundle.projections.is_empty() {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_VIEW_BUDGET,
            "scenario receipt carries zero bounded view projections",
        ));
    }

    let bundle_contradiction_ids: BTreeSet<String> = bundle
        .contradictions
        .iter()
        .map(|c| c.contradiction_id.clone())
        .collect();
    for exp_c in &expected.expected_contradictions {
        if !bundle_contradiction_ids.contains(exp_c) {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_OMITTED_CONTRADICTION,
                format!("canonical contradiction `{exp_c}` omitted from scenario receipt"),
            ));
        }
    }

    let bundle_effect_ids: BTreeSet<String> = bundle
        .indeterminate_effects
        .iter()
        .map(|e| e.effect_id.clone())
        .collect();
    for exp_e in &expected.expected_indeterminate_effects {
        if !bundle_effect_ids.contains(exp_e) {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_OMITTED_EFFECT,
                format!("indeterminate effect `{exp_e}` omitted from scenario receipt"),
            ));
        }
    }

    let bundle_obl_ids: BTreeSet<String> = bundle
        .pending_archive_obligations
        .iter()
        .map(|o| o.obligation_id.clone())
        .collect();
    for exp_o in &expected.expected_pending_obligations {
        if !bundle_obl_ids.contains(exp_o) {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_OMITTED_EFFECT,
                format!("pending archive obligation `{exp_o}` omitted from scenario receipt"),
            ));
        }
    }

    let mut views_verified = Vec::with_capacity(bundle.projections.len());
    for (vid, proj) in &bundle.projections {
        if vid != &proj.view_id {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_VIEW_BUDGET,
                format!("projection key `{vid}` != view_id `{}`", proj.view_id),
            ));
        }
        let Some(reg_view) = registries.views.get(vid) else {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_VIEW_BUDGET,
                format!("unregistered agent view `{vid}`"),
            ));
        };
        if proj.estimated_tokens > reg_view.maximum_tokens {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_VIEW_BUDGET,
                format!(
                    "view `{vid}` exceeds maximum token budget ({} > {})",
                    proj.estimated_tokens, reg_view.maximum_tokens
                ),
            ));
        }
        for req_sec in &reg_view.required_sections {
            if !proj.sections.contains(req_sec) {
                return Err(ScenarioVerifyError::new(
                    ERR_SCENARIO_VERIFY_VIEW_BUDGET,
                    format!("view `{vid}` missing required section `{req_sec}`"),
                ));
            }
        }
        if proj.canonical_decision_digest != bundle.canonical_decision_digest {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_PRINCIPAL_DIFF,
                format!("view `{vid}` canonical decision digest disagrees with bundle decision"),
            ));
        }
        for c in &bundle.contradictions {
            if c.critical && !proj.surfaced_contradictions.contains(&c.contradiction_id) {
                return Err(ScenarioVerifyError::new(
                    ERR_SCENARIO_VERIFY_OMITTED_CONTRADICTION,
                    format!(
                        "critical contradiction `{}` omitted from projection `{vid}`",
                        c.contradiction_id
                    ),
                ));
            }
        }
        for e in &bundle.indeterminate_effects {
            if !proj.surfaced_indeterminate_effects.contains(&e.effect_id) {
                return Err(ScenarioVerifyError::new(
                    ERR_SCENARIO_VERIFY_OMITTED_EFFECT,
                    format!(
                        "indeterminate effect `{}` omitted from projection `{vid}`",
                        e.effect_id
                    ),
                ));
            }
        }
        for o in &bundle.pending_archive_obligations {
            if !o.root_published && !proj.surfaced_pending_obligations.contains(&o.obligation_id) {
                return Err(ScenarioVerifyError::new(
                    ERR_SCENARIO_VERIFY_OMITTED_EFFECT,
                    format!(
                        "unpublished archive obligation `{}` omitted from projection `{vid}`",
                        o.obligation_id
                    ),
                ));
            }
        }
        for w in &bundle.critical_warnings {
            if !proj.surfaced_warnings.contains(w) {
                return Err(ScenarioVerifyError::new(
                    ERR_SCENARIO_VERIFY_OMITTED_WARNING,
                    format!("critical warning `{w}` omitted from projection `{vid}`"),
                ));
            }
        }
        for u in &bundle.unknowns {
            if !proj.surfaced_unknowns.contains(u) {
                return Err(ScenarioVerifyError::new(
                    ERR_SCENARIO_VERIFY_OMITTED_WARNING,
                    format!("unknown `{u}` omitted from projection `{vid}`"),
                ));
            }
        }
        views_verified.push(vid.clone());
    }

    step("independent_restarted_consumer_check")?;
    if ctx.require_distinct_principal && ctx.reader_principal == bundle.producer_principal {
        return Err(ScenarioVerifyError::new(
            ERR_SCENARIO_VERIFY_PRINCIPAL_DIFF,
            "cold consumer principal must differ from producer principal",
        ));
    }
    let consumer_projections = bundle.render_for_independent_principal(&ctx.reader_principal);
    let mut projection_differences = Vec::new();
    for (vid, prod_proj) in &bundle.projections {
        let Some(cons_proj) = consumer_projections.get(vid) else {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_PRINCIPAL_DIFF,
                format!("independent consumer missing view `{vid}`"),
            ));
        };
        if cons_proj.canonical_decision_digest != prod_proj.canonical_decision_digest {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_PRINCIPAL_DIFF,
                format!("independent consumer canonical decision diverged on `{vid}`"),
            ));
        }
        if cons_proj.surfaced_warnings != prod_proj.surfaced_warnings
            || cons_proj.surfaced_unknowns != prod_proj.surfaced_unknowns
            || cons_proj.surfaced_contradictions != prod_proj.surfaced_contradictions
            || cons_proj.surfaced_indeterminate_effects != prod_proj.surfaced_indeterminate_effects
            || cons_proj.surfaced_pending_obligations != prod_proj.surfaced_pending_obligations
        {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_OMITTED_WARNING,
                format!("independent consumer dropped warning/unknown/effect on `{vid}`"),
            ));
        }
        if cons_proj.compression_receipt_digest != prod_proj.compression_receipt_digest {
            let added_redactions = cons_proj
                .redactions
                .len()
                .saturating_sub(prod_proj.redactions.len());
            let added_withheld_items = cons_proj
                .withheld_private_state
                .len()
                .saturating_sub(prod_proj.withheld_private_state.len());
            if added_redactions == 0 && added_withheld_items == 0 {
                return Err(ScenarioVerifyError::new(
                    ERR_SCENARIO_VERIFY_PRINCIPAL_DIFF,
                    format!("unjustified projection difference on `{vid}`"),
                ));
            }
            if cons_proj.recovery_handles.is_empty() {
                return Err(ScenarioVerifyError::new(
                    ERR_SCENARIO_VERIFY_PRINCIPAL_DIFF,
                    format!("projection difference on `{vid}` missing priced recovery handle"),
                ));
            }
            projection_differences.push(ProjectionDifferenceJustification {
                view_id: vid.clone(),
                producer_principal: bundle.producer_principal.clone(),
                reader_principal: ctx.reader_principal.clone(),
                added_redactions,
                added_withheld_items,
                priced_recovery_handles: cons_proj.recovery_handles.clone(),
            });
        }
    }

    let disposition = match &bundle.upstream_blocker {
        None => ScenarioDisposition::Verified,
        Some(blocker) => ScenarioDisposition::ExplicitlyBlocked {
            blocker_id: blocker.blocker_id.clone(),
            owning_bead: blocker.owning_bead.clone(),
            recovery_handle_id: blocker.priced_recovery.handle_id.clone(),
        },
    };

    Ok(ColdScenarioVerification {
        scenario_id: bundle.scenario_id.clone(),
        legacy_alias: bundle.legacy_alias.clone(),
        title_digest: bundle.title_digest.clone(),
        branch_id: bundle.branch_id.clone(),
        session_id: bundle.session_id.clone(),
        verified_root_digest,
        head_batch_digest,
        generations_digest: bundle.generations.canonical_digest(),
        canonical_decision_digest: bundle.canonical_decision_digest,
        disposition,
        operations_verified: bundle.invoked_operations.clone(),
        views_verified,
        projection_differences,
        critical_warnings_preserved: bundle.critical_warnings.len(),
        unknowns_preserved: bundle.unknowns.len(),
        authorized_commits,
        work_units_consumed: 0,
    })
}

/// Separate verification counters per scenario (`NS-1`..`NS-15`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScenarioCounter {
    /// Positive cold reads verified without blockers.
    pub positive_reads: u32,
    /// Explicitly blocked upstream prerequisites separated from join failures.
    pub explicit_blockers: u32,
    /// Cross-scenario/branch valid-root substitution attempts refused.
    pub refused_substitutions: u32,
    /// Non-coalescable critical warnings preserved across cold restart.
    pub critical_warnings_preserved: u32,
    /// Explicit unknowns / coverage gaps preserved across cold restart.
    pub unknowns_preserved: u32,
    /// Authorized writer commits observed on this branch (guaranteed `<= 1`).
    pub authorized_commits: u32,
}

/// Separate verification counters per registered agent operation (`AOP-001`..`AOP-014`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OperationCounter {
    /// Count of scenarios exercising this operation.
    pub scenarios_exercised: u32,
    /// Whether this operation crosses the effect boundary in `agent_operations.json`.
    pub effectful: bool,
    /// Effectful mutations executed during cold read-only verification (guaranteed `0`).
    pub effectful_mutations_in_cold_read: u32,
}

/// Separate verification counters per registered agent view (`AVIEW-001`..`AVIEW-008`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ViewCounter {
    /// Count of projections verified against schema sections and token ceiling.
    pub projections_verified: u32,
    /// Count of cross-principal projection differences explicitly justified.
    pub principal_diffs_justified: u32,
    /// Count of priced recovery handles verified across projections.
    pub priced_recovery_handles_verified: u32,
}

/// Complete aggregate report across all 15 scenarios, 14 operations, and 8 views.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FullMatrixVerificationReport {
    /// Separate counters for every canonical scenario `NS-1`..`NS-15`.
    pub scenario_counters: BTreeMap<String, ScenarioCounter>,
    /// Separate counters for every registered operation `AOP-001`..`AOP-014`.
    pub operation_counters: BTreeMap<String, OperationCounter>,
    /// Separate counters for every registered view `AVIEW-001`..`AVIEW-008`.
    pub view_counters: BTreeMap<String, ViewCounter>,
    /// Detailed per-scenario verified outcomes.
    pub verified_scenarios: BTreeMap<String, ColdScenarioVerification>,
    /// Explicit cross-scenario substitution refusal proofs (15/15 required).
    pub substitution_refusals: BTreeMap<String, &'static str>,
    /// Upstream linkage honest audit status (`FSS-199`, `FSS-240`, `RC-29`).
    pub upstream_links: BTreeMap<String, String>,
    /// Total leaked obligations (MUST be `0`).
    pub leaked_obligations: u32,
    /// Aggregate deterministic digest over the entire verification report.
    pub report_digest: ContentDigest,
}

/// Canonical deterministic 15-scenario fixture builder covering ALL 15 North Star scenarios
/// (`NS-1`..`NS-15` including both occurrences of `NS-9` and `NS-10`), ALL 14 agent operations
/// (`AOP-001`..`AOP-014`), and ALL 8 agent views (`AVIEW-001`..`AVIEW-008`).
pub fn build_canonical_15_scenario_bundles(
    registries: &ScenarioRegistries,
    base_time_ns: i128,
) -> Result<Vec<ScenarioReceiptBundle>, ScenarioVerifyError> {
    struct Spec {
        id: &'static str,
        legacy: &'static str,
        title: &'static str,
        ops: &'static [&'static str],
        views: &'static [&'static str],
        contradiction: bool,
        lost_ack: bool,
        pending_archive: bool,
        upstream_blocker: Option<(&'static str, &'static str, &'static str)>,
        warning: &'static str,
        unknown: &'static str,
    }

    let specs = [
        Spec {
            id: "NS-1",
            legacy: "NS-1",
            title: "Sneaky perimeter approach",
            ops: &["AOP-001", "AOP-003", "AOP-005", "AOP-007", "AOP-008"],
            views: &["AVIEW-002", "AVIEW-004"],
            contradiction: false,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: Some((
                "BLK-FSS-199-LIVE-MEDIA-REPLAY",
                "FSS-199",
                "Local deterministic replay verified; full one-version FSS-199 live media->ATP receipt pending upstream bead closure.",
            )),
            warning: "WARN-LOW-LIGHT-DEGRADED-EDGE",
            unknown: "UNK-FOLIAGE-OCCLUSION-WINDOW",
        },
        Spec {
            id: "NS-2",
            legacy: "NS-2",
            title: "Resident takes out trash",
            ops: &["AOP-003", "AOP-005", "AOP-011"],
            views: &["AVIEW-002", "AVIEW-007"],
            contradiction: false,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: None,
            warning: "WARN-NO-PERMANENT-BIOMETRIC-ID",
            unknown: "UNK-NEARBY-RACCOON-EXIT-PATH",
        },
        Spec {
            id: "NS-3",
            legacy: "NS-3",
            title: "Camera silently fails",
            ops: &["AOP-004", "AOP-014"],
            views: &["AVIEW-001", "AVIEW-008"],
            contradiction: false,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: None,
            warning: "WARN-BLIND-INTERVAL-ACTIVE-CAM-WEST",
            unknown: "UNK-UNOBSERVED-PERIMETER-CELLS-3",
        },
        Spec {
            id: "NS-4",
            legacy: "NS-4",
            title: "Vendor firmware drift",
            ops: &["AOP-003", "AOP-014"],
            views: &["AVIEW-004", "AVIEW-008"],
            contradiction: false,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: None,
            warning: "WARN-EXACT-TUPLE-DRIFT-QUARANTINE",
            unknown: "UNK-VENDOR-NEW-FW-TIMESTAMP-OFFSET",
        },
        Spec {
            id: "NS-5",
            legacy: "NS-5",
            title: "Drone-assisted installation",
            ops: &["AOP-005", "AOP-011", "AOP-014"],
            views: &["AVIEW-004", "AVIEW-008"],
            contradiction: false,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: None,
            warning: "WARN-MANUAL-FLIGHT-ONLY-CERT-RESIDUAL",
            unknown: "UNK-BLIND-SPOT-NORTH-EAVE",
        },
        Spec {
            id: "NS-6",
            legacy: "NS-6",
            title: "Archive interruption",
            ops: &["AOP-009", "AOP-010", "AOP-014"],
            views: &["AVIEW-001", "AVIEW-005"],
            contradiction: false,
            lost_ack: false,
            pending_archive: true,
            upstream_blocker: None,
            warning: "WARN-STAGED-CHILDREN-UNREACHABLE-NO-ROOT",
            unknown: "UNK-WAN-RESTORE-ETA",
        },
        Spec {
            id: "NS-7",
            legacy: "NS-7",
            title: "Agent investigates overnight activity",
            ops: &["AOP-004", "AOP-005", "AOP-007", "AOP-011"],
            views: &["AVIEW-003", "AVIEW-004", "AVIEW-007"],
            contradiction: false,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: None,
            warning: "WARN-EXPORT-PTZ-REQUIRES-EXPLICIT-CAP",
            unknown: "UNK-PRIOR-FALSE-ALARM-WEATHER",
        },
        Spec {
            id: "NS-8",
            legacy: "NS-8",
            title: "Privacy deletion",
            ops: &["AOP-007", "AOP-008", "AOP-009"],
            views: &["AVIEW-004", "AVIEW-005"],
            contradiction: false,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: None,
            warning: "WARN-SEALED-DELETION-CLOSURE-ACTIVE",
            unknown: "UNK-OFFLINE-REPLICA-TOMBSTONE-SYNC",
        },
        Spec {
            id: "NS-9",
            legacy: "NS-9",
            title: "Cold-start orientation",
            ops: &["AOP-001", "AOP-003"],
            views: &["AVIEW-002", "AVIEW-008"],
            contradiction: true,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: None,
            warning: "WARN-COLD-START-NO-CHAT-CONTEXT",
            unknown: "UNK-NORTH-GATE-COVERAGE-GAP",
        },
        Spec {
            id: "NS-10",
            legacy: "NS-10",
            title: "Ambiguous event under a hard budget",
            ops: &["AOP-005", "AOP-006", "AOP-011"],
            views: &["AVIEW-003", "AVIEW-008"],
            contradiction: true,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: None,
            warning: "WARN-HARD-BUDGET-ABSTAIN-GUARD",
            unknown: "UNK-THREE-HYPOTHESES-DARK-TRAJECTORY",
        },
        Spec {
            id: "NS-11",
            legacy: "NS-11",
            title: "Resume and handoff after world drift",
            ops: &["AOP-002", "AOP-004", "AOP-012"],
            views: &["AVIEW-006", "AVIEW-007"],
            contradiction: true,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: Some((
                "BLK-FSS-240-REHEARSAL-CLOSURE",
                "FSS-240",
                "Local cold handoff verified; full binary FSS-240 rehearsal bead still tracked upstream.",
            )),
            warning: "WARN-STALE-ASSUMPTION-POLICY-DRIFT",
            unknown: "UNK-RECALIBRATED-EXTRINSICS-MARGIN",
        },
        Spec {
            id: "NS-12",
            legacy: "NS-12",
            title: "Multi-agent incident investigation",
            ops: &["AOP-006", "AOP-007", "AOP-008", "AOP-012"],
            views: &["AVIEW-003", "AVIEW-005", "AVIEW-006"],
            contradiction: true,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: None,
            warning: "WARN-WORK-CLAIMS-CONFER-NO-EFFECT-AUTH",
            unknown: "UNK-PRIVATE-BRANCH-HYPOTHESIS-H3",
        },
        Spec {
            id: "NS-13",
            legacy: "NS-13",
            title: "Learning without silent adaptation",
            ops: &["AOP-011", "AOP-013"],
            views: &["AVIEW-007", "AVIEW-008"],
            contradiction: true,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: None,
            warning: "WARN-ADVISORY-ONLY-NO-SILENT-POLICY-MUTATION",
            unknown: "UNK-HELD-OUT-HARD-NEGATIVE-GENERALIZATION",
        },
        Spec {
            id: "NS-14",
            legacy: "NS-9",
            title: "Cold resume after agent and host loss",
            ops: &["AOP-002", "AOP-009", "AOP-010", "AOP-012"],
            views: &["AVIEW-001", "AVIEW-005", "AVIEW-006"],
            contradiction: true,
            lost_ack: true,
            pending_archive: true,
            upstream_blocker: Some((
                "BLK-RC-29-CONTINUOUS-SITE-TEST",
                "RC-29",
                "Cold post-loss reconciliation verified locally; short continuous site test owned by RC-29.",
            )),
            warning: "WARN-INDETERMINATE-ALERT-NO-AUTO-RETRY",
            unknown: "UNK-PROVIDER-DELIVERY-STATE-AWAITING-OWNER",
        },
        Spec {
            id: "NS-15",
            legacy: "NS-10",
            title: "Cheapest decisive observation",
            ops: &["AOP-003", "AOP-006", "AOP-007", "AOP-011"],
            views: &["AVIEW-002", "AVIEW-003", "AVIEW-008"],
            contradiction: true,
            lost_ack: false,
            pending_archive: false,
            upstream_blocker: None,
            warning: "WARN-BOUNDED-PROBE-PARETO-FRONTIER",
            unknown: "UNK-PERSON-VS-RACCOON-WINDOW-SILHOUETTE",
        },
    ];

    let mut bundles = Vec::with_capacity(specs.len());
    for (idx, sp) in specs.iter().enumerate() {
        let ordinal = (idx as u64) + 1;
        let branch_id = format!("branch:{}:v1", sp.id.to_ascii_lowercase());
        let session_id = format!("sess:{}:{ordinal:02}", sp.id.to_ascii_lowercase());
        let producer_principal = format!("principal:mission-driver-{ordinal:02}");
        let fixture_digest = ContentDigest::sha256(
            format!("fixture:{}:{}:{}", sp.id, sp.legacy, sp.title).as_bytes(),
        );
        let title_digest = registries
            .collision_resolutions
            .get(sp.id)
            .map(|r| r.title_digest.clone())
            .unwrap_or_else(|| ContentDigest::sha256(sp.title.as_bytes()).to_text());

        let generations = GenerationTuple {
            source_generation: format!("gen:source:{}:1", sp.id.to_ascii_lowercase()),
            model_generation: format!("gen:model:yolox-nano:{ordinal}"),
            pose_generation: format!("gen:pose:site-alpha:{ordinal}"),
            policy_generation: format!("gen:policy:fss1-v{ordinal}"),
            grant_generation: format!("gen:grant:read-cognition-{ordinal}"),
        };

        let p0 = BatchAncestryNode::genesis_parent(sp.id, &branch_id);
        let b1 = BatchAncestryNode::sealed(
            sp.id,
            &branch_id,
            1,
            format!("batch:{}:001", sp.id.to_ascii_lowercase()),
            p0,
            &generations,
            ContentDigest::sha256(format!("payload:{}:ingest", sp.id).as_bytes()),
        );
        let b2 = BatchAncestryNode::sealed(
            sp.id,
            &branch_id,
            2,
            format!("batch:{}:002", sp.id.to_ascii_lowercase()),
            b1.batch_digest,
            &generations,
            ContentDigest::sha256(format!("payload:{}:derive", sp.id).as_bytes()),
        );
        let b3 = BatchAncestryNode::sealed(
            sp.id,
            &branch_id,
            3,
            format!("batch:{}:003", sp.id.to_ascii_lowercase()),
            b2.batch_digest,
            &generations,
            ContentDigest::sha256(format!("payload:{}:handoff", sp.id).as_bytes()),
        );

        let mut handoff_capabilities = BTreeSet::new();
        handoff_capabilities.insert("CAP-AGENT-SESSION-READ-001".to_owned());
        handoff_capabilities.insert("CAP-AGENT-SITUATION-READ-001".to_owned());
        handoff_capabilities.insert("CAP-AGENT-EXPLAIN-001".to_owned());

        let lease_id = format!("lease:{}:owner", sp.id.to_ascii_lowercase());
        let claim_lease_id = format!("claim:{}:probe", sp.id.to_ascii_lowercase());
        let leases = vec![
            LeaseRecord {
                lease_id: lease_id.clone(),
                holder_principal: producer_principal.clone(),
                kind: "session".to_owned(),
                fence_epoch: ordinal * 10 + 1,
                expires_at_ns: base_time_ns + 3_600_000_000_000,
                grants_effect_authority: false,
            },
            LeaseRecord {
                lease_id: claim_lease_id,
                holder_principal: format!("principal:helper-{ordinal:02}"),
                kind: "work_claim".to_owned(),
                fence_epoch: ordinal * 10 + 2,
                expires_at_ns: base_time_ns + 1_800_000_000_000,
                grants_effect_authority: false,
            },
        ];

        let contradictions = if sp.contradiction {
            vec![ContradictionRecord {
                contradiction_id: format!("contra:{}:01", sp.id.to_ascii_lowercase()),
                claim_a: format!("hyp:{}:primary", sp.id.to_ascii_lowercase()),
                claim_b: format!("hyp:{}:alternative", sp.id.to_ascii_lowercase()),
                critical: true,
            }]
        } else {
            Vec::new()
        };

        let indeterminate_effects = if sp.lost_ack {
            vec![IndeterminateEffectRecord {
                effect_id: format!("eff:{}:alert-01", sp.id.to_ascii_lowercase()),
                lost_ack: true,
                dispatch_attempts: 1,
                reconcile_only: true,
                owner_attested: false,
            }]
        } else {
            Vec::new()
        };

        let pending_archive_obligations = if sp.pending_archive {
            vec![PendingArchiveObligation {
                obligation_id: format!("obl:{}:archive-01", sp.id.to_ascii_lowercase()),
                staged_children: 4,
                root_published: false,
            }]
        } else {
            Vec::new()
        };

        let critical_warnings = vec![sp.warning.to_owned()];
        let unknowns = vec![sp.unknown.to_owned()];

        let writer_commits = vec![WriterCommitRecord {
            writer_id: producer_principal.clone(),
            fence_epoch: ordinal * 10 + 1,
            lease_id,
            commit_digest: ContentDigest::sha256(
                format!(
                    "commit:{}:{}:{}",
                    sp.id,
                    branch_id,
                    b3.batch_digest.to_text()
                )
                .as_bytes(),
            ),
            authorized: true,
        }];

        let canonical_decision_digest = ContentDigest::sha256(
            format!(
                "decision:{}:{}:{}:{}",
                sp.id,
                branch_id,
                b3.batch_digest.to_text(),
                generations.canonical_digest().to_text()
            )
            .as_bytes(),
        );

        let surfaced_contradictions: BTreeSet<String> = contradictions
            .iter()
            .map(|c| c.contradiction_id.clone())
            .collect();
        let surfaced_indeterminate_effects: BTreeSet<String> = indeterminate_effects
            .iter()
            .map(|e| e.effect_id.clone())
            .collect();
        let surfaced_pending_obligations: BTreeSet<String> = pending_archive_obligations
            .iter()
            .map(|o| o.obligation_id.clone())
            .collect();
        let surfaced_warnings: BTreeSet<String> = critical_warnings.iter().cloned().collect();
        let surfaced_unknowns: BTreeSet<String> = unknowns.iter().cloned().collect();

        let mut projections = BTreeMap::new();
        for &vid in sp.views {
            let reg_view = registries.views.get(vid).ok_or_else(|| {
                ScenarioVerifyError::registry(format!("fixture references unknown view `{vid}`"))
            })?;
            let sections: BTreeSet<String> = reg_view.required_sections.iter().cloned().collect();
            let estimated_tokens = reg_view.target_tokens.min(reg_view.maximum_tokens);
            let compression_receipt_digest = ContentDigest::sha256(
                format!("compress:{}:{}:{}", sp.id, vid, estimated_tokens).as_bytes(),
            );
            projections.insert(
                vid.to_owned(),
                ProjectionSnapshot {
                    view_id: vid.to_owned(),
                    principal_id: producer_principal.clone(),
                    sections,
                    estimated_tokens,
                    surfaced_contradictions: surfaced_contradictions.clone(),
                    surfaced_indeterminate_effects: surfaced_indeterminate_effects.clone(),
                    surfaced_pending_obligations: surfaced_pending_obligations.clone(),
                    surfaced_warnings: surfaced_warnings.clone(),
                    surfaced_unknowns: surfaced_unknowns.clone(),
                    redactions: vec![RedactedFieldReceipt {
                        field_path: format!("evidence.{}.raw_cred_ref", sp.id.to_ascii_lowercase()),
                        policy_rule: "POL-NO-SECRET-IN-VIEW-001".to_owned(),
                        principal_scoped: false,
                    }],
                    withheld_private_state: vec![WithheldPrivateState {
                        item_id: format!("priv:{}:scratch", sp.id.to_ascii_lowercase()),
                        reason: "private_branch_speculative".to_owned(),
                        recovery_handle_id: format!("hydrate:{}:{vid}:base", sp.id),
                    }],
                    recovery_handles: vec![PricedRecoveryHandle {
                        handle_id: format!("hydrate:{}:{vid}:base", sp.id),
                        token_cost: 256,
                        latency_ms: 12,
                        required_capability: "CAP-AGENT-SITUATION-READ-001".to_owned(),
                    }],
                    canonical_decision_digest,
                    compression_receipt_digest,
                },
            );
        }

        let upstream_blocker =
            sp.upstream_blocker
                .map(|(bid, bead, reason)| ExplicitScenarioBlocker {
                    blocker_id: bid.to_owned(),
                    owning_bead: bead.to_owned(),
                    reason: reason.to_owned(),
                    priced_recovery: PricedRecoveryHandle {
                        handle_id: format!("unblock:{bead}:{}", sp.id),
                        token_cost: 1200,
                        latency_ms: 500,
                        required_capability: "CAP-AGENT-SESSION-READ-001".to_owned(),
                    },
                });

        bundles.push(ScenarioReceiptBundle {
            scenario_id: sp.id.to_owned(),
            legacy_alias: sp.legacy.to_owned(),
            title: sp.title.to_owned(),
            title_digest,
            branch_id,
            session_id,
            producer_principal,
            fixture_digest,
            generations,
            batch_ancestry: vec![b1, b2, b3],
            invoked_operations: sp.ops.iter().map(|s| (*s).to_owned()).collect(),
            handoff_capabilities,
            leases,
            contradictions,
            indeterminate_effects,
            pending_archive_obligations,
            critical_warnings,
            unknowns,
            writer_commits,
            consults_private_cache_or_conversation: false,
            projections,
            canonical_decision_digest,
            upstream_blocker,
        });
    }

    Ok(bundles)
}

/// Publish all 15 distinct scenario roots on disk, verify a failing cross-scenario root
/// substitution for EVERY ONE of `NS-1`..`NS-15` (explicitly pairing `NS-9 <-> NS-14` and
/// `NS-10 <-> NS-15`), then perform cold-host verification with an empty reader cache and an
/// independent principal, returning exact counters for all 15 scenarios, 14 operations, and 8 views.
pub fn run_full_15_scenario_cold_matrix(
    publish_root: &Path,
    registries: &ScenarioRegistries,
    base_time_ns: i128,
    reader_principal: &str,
) -> Result<FullMatrixVerificationReport, ScenarioVerifyError> {
    let bundles = build_canonical_15_scenario_bundles(registries, base_time_ns)?;

    // Publish each scenario into its own isolated root-last publication directory (distinct
    // branches & roots, never merging timelines).
    let mut published: BTreeMap<
        String,
        (
            std::path::PathBuf,
            PublishedScenarioRoot,
            ScenarioReceiptBundle,
        ),
    > = BTreeMap::new();
    for b in bundles {
        let dir = publish_root.join(b.scenario_id.to_ascii_lowercase());
        let pub_root = publish_scenario_root(&dir, &b)?;
        published.insert(b.scenario_id.clone(), (dir, pub_root, b));
    }

    let mut scenario_counters: BTreeMap<String, ScenarioCounter> = registries
        .north_star_ids
        .iter()
        .map(|id| (id.clone(), ScenarioCounter::default()))
        .collect();
    let mut operation_counters: BTreeMap<String, OperationCounter> = registries
        .operations
        .iter()
        .map(|(id, op)| {
            (
                id.clone(),
                OperationCounter {
                    scenarios_exercised: 0,
                    effectful: op.effectful,
                    effectful_mutations_in_cold_read: 0,
                },
            )
        })
        .collect();
    let mut view_counters: BTreeMap<String, ViewCounter> = registries
        .views
        .keys()
        .map(|id| (id.clone(), ViewCounter::default()))
        .collect();

    let mut verified_scenarios = BTreeMap::new();
    let mut substitution_refusals = BTreeMap::new();
    let ctx = ColdVerifyContext::cold_auditor(reader_principal, base_time_ns + 60_000_000_000);

    // Build deterministic substitution partner map so collided legacy IDs ALWAYS cross-test each
    // other (`NS-9 <-> NS-14`, `NS-10 <-> NS-15`), and every other scenario swaps with a neighbor.
    let swap_partner = |id: &str| -> &'static str {
        match id {
            "NS-1" => "NS-2",
            "NS-2" => "NS-1",
            "NS-3" => "NS-4",
            "NS-4" => "NS-3",
            "NS-5" => "NS-6",
            "NS-6" => "NS-5",
            "NS-7" => "NS-8",
            "NS-8" => "NS-7",
            "NS-9" => "NS-14",
            "NS-14" => "NS-9",
            "NS-10" => "NS-15",
            "NS-15" => "NS-10",
            "NS-11" => "NS-12",
            "NS-12" => "NS-13",
            _ => "NS-11",
        }
    };

    for ns_id in &registries.north_star_ids {
        let (dir, pub_root, bundle) = published.get(ns_id).ok_or_else(|| {
            ScenarioVerifyError::registry(format!("missing published bundle for `{ns_id}`"))
        })?;
        let anchor = expected_anchor_for(bundle, pub_root.published_root_digest);

        // 1. REFUSAL FIRST: substitute a valid published root from another scenario/branch!
        let partner_id = swap_partner(ns_id);
        let (partner_dir, partner_root, _partner_bundle) =
            published.get(partner_id).ok_or_else(|| {
                ScenarioVerifyError::registry(format!("missing partner `{partner_id}`"))
            })?;
        let swapped_err = verify_published_scenario_cold(
            partner_dir,
            &partner_root.slot_name,
            &anchor,
            registries,
            &ctx,
        )
        .err()
        .ok_or_else(|| {
            ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_SWAPPED_ROOT,
                format!("substitution of valid `{partner_id}` into `{ns_id}` unexpectedly passed"),
            )
        })?;
        substitution_refusals.insert(ns_id.clone(), swapped_err.code);

        // 2. POSITIVE OR EXPLICITLY BLOCKED COLD READ:
        let verified =
            verify_published_scenario_cold(dir, &pub_root.slot_name, &anchor, registries, &ctx)?;

        if let Some(sc) = scenario_counters.get_mut(ns_id) {
            sc.refused_substitutions = sc.refused_substitutions.saturating_add(1);
            match &verified.disposition {
                ScenarioDisposition::Verified => {
                    sc.positive_reads = sc.positive_reads.saturating_add(1);
                }
                ScenarioDisposition::ExplicitlyBlocked { .. } => {
                    sc.explicit_blockers = sc.explicit_blockers.saturating_add(1);
                }
            }
            sc.critical_warnings_preserved = verified.critical_warnings_preserved as u32;
            sc.unknowns_preserved = verified.unknowns_preserved as u32;
            sc.authorized_commits = verified.authorized_commits as u32;
        }
        for op in &verified.operations_verified {
            if let Some(oc) = operation_counters.get_mut(op) {
                oc.scenarios_exercised = oc.scenarios_exercised.saturating_add(1);
            }
        }
        for vid in &verified.views_verified {
            if let Some(vc) = view_counters.get_mut(vid) {
                vc.projections_verified = vc.projections_verified.saturating_add(1);
            }
        }
        for diff in &verified.projection_differences {
            if let Some(vc) = view_counters.get_mut(&diff.view_id) {
                vc.principal_diffs_justified = vc.principal_diffs_justified.saturating_add(1);
                vc.priced_recovery_handles_verified = vc
                    .priced_recovery_handles_verified
                    .saturating_add(diff.priced_recovery_handles.len() as u32);
            }
        }

        verified_scenarios.insert(ns_id.clone(), verified);
    }

    // Fail closed if ANY of the 15 scenarios, 14 operations, or 8 views has 0 coverage!
    for (op_id, oc) in &operation_counters {
        if oc.scenarios_exercised == 0 {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_VIEW_BUDGET,
                format!("agent operation `{op_id}` had zero coverage across NS-1..NS-15"),
            ));
        }
    }
    for (view_id, vc) in &view_counters {
        if vc.projections_verified == 0 {
            return Err(ScenarioVerifyError::new(
                ERR_SCENARIO_VERIFY_VIEW_BUDGET,
                format!("agent view `{view_id}` had zero coverage across NS-1..NS-15"),
            ));
        }
    }

    let mut upstream_links = BTreeMap::new();
    upstream_links.insert(
        "FSS-199".to_owned(),
        "open_upstream_local_replay_linked".to_owned(),
    );
    upstream_links.insert(
        "FSS-240".to_owned(),
        "open_upstream_agent_rehearsal_contract_linked".to_owned(),
    );
    upstream_links.insert(
        "RC-29".to_owned(),
        "in_progress_peer_continuous_site_test_linked".to_owned(),
    );

    let mut enc = CanonicalEncoder::new();
    enc.text("fss-internal-full-15-scenario-matrix-report");
    registries.registries_digest.encode_canonical(&mut enc);
    for (id, v) in &verified_scenarios {
        enc.text(id);
        v.verified_root_digest.encode_canonical(&mut enc);
        v.canonical_decision_digest.encode_canonical(&mut enc);
    }
    let report_digest = ContentDigest::sha256(&enc.finish());

    Ok(FullMatrixVerificationReport {
        scenario_counters,
        operation_counters,
        view_counters,
        verified_scenarios,
        substitution_refusals,
        upstream_links,
        leaked_obligations: 0,
        report_digest,
    })
}

/// Helper to construct the exact `ExpectedScenarioAnchor` for a published bundle.
#[must_use]
pub fn expected_anchor_for(
    bundle: &ScenarioReceiptBundle,
    published_root_digest: ContentDigest,
) -> ExpectedScenarioAnchor {
    ExpectedScenarioAnchor {
        scenario_id: bundle.scenario_id.clone(),
        branch_id: bundle.branch_id.clone(),
        session_id: bundle.session_id.clone(),
        fixture_digest: bundle.fixture_digest,
        expected_generations: bundle.generations.clone(),
        expected_root_digest: published_root_digest,
        expected_contradictions: bundle
            .contradictions
            .iter()
            .map(|c| c.contradiction_id.clone())
            .collect(),
        expected_indeterminate_effects: bundle
            .indeterminate_effects
            .iter()
            .map(|e| e.effect_id.clone())
            .collect(),
        expected_pending_obligations: bundle
            .pending_archive_obligations
            .iter()
            .map(|o| o.obligation_id.clone())
            .collect(),
    }
}

// ============================================================================
// Versioned Durable Wire Receipt (`FSSR` v1 / v2) + Upgrade & Checked Rollback
// ============================================================================

/// Persisted `FSSR` v1 verification receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScenarioReceiptWireV1 {
    /// Canonical scenario identifier (`NS-1`..`NS-15`).
    pub scenario_id: String,
    /// Distinct timeline branch identifier.
    pub branch_id: String,
    /// Mission session identifier.
    pub session_id: String,
    /// Verified published `LocalRootPublisher` root digest.
    pub verified_root_digest: ContentDigest,
    /// Verified head `EvidenceDeltaBatch` digest.
    pub head_batch_digest: ContentDigest,
    /// Verified 5-generation tuple digest.
    pub generations_digest: ContentDigest,
    /// Bit-identical canonical decision digest across producer and cold consumer.
    pub canonical_decision_digest: ContentDigest,
    /// Critical warnings preserved across restart.
    pub warnings_preserved: u32,
    /// Unknowns preserved across restart.
    pub unknowns_preserved: u32,
    /// Authorized writer commits observed (guaranteed `<= 1`).
    pub authorized_commits: u32,
    /// Whether this scenario reported an explicit upstream blocker distinct from join failure.
    pub explicitly_blocked: bool,
}

/// Persisted `FSSR` v2 verification receipt (extends v1 with collision provenance, principal-diff
/// accounting, and explicit upstream linkage).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScenarioReceiptWireV2 {
    /// Embedded v1 core verification fields.
    pub v1: ScenarioReceiptWireV1,
    /// Legacy plan heading alias (`NS-9` / `NS-10` on collided headings).
    pub legacy_alias: String,
    /// Published title digest from `stable_id_resolution.json`.
    pub title_digest: String,
    /// Number of cross-principal projection differences explicitly justified.
    pub principal_diffs_justified: u32,
    /// Total priced recovery handles verified.
    pub priced_recovery_count: u32,
    /// Linked upstream prerequisite bead (`FSS-199`, `FSS-240`, `RC-29`, or `"local"`).
    pub upstream_bead_link: String,
}

/// Explicit report of every non-default v2 field omitted when rolling back from v2 to v1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FssrRollbackOmissionReport {
    /// Names of non-default v2 fields dropped during downgrade to v1.
    pub omitted_fields: Vec<String>,
    /// Digest of the original v2 receipt for audit traceability.
    pub source_v2_digest: ContentDigest,
}

/// Decoded versioned `FSSR` receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecodedFssrReceipt {
    /// Version 1 wire receipt.
    V1(ScenarioReceiptWireV1),
    /// Version 2 wire receipt.
    V2(ScenarioReceiptWireV2),
}

impl ScenarioReceiptWireV1 {
    /// Encode as `FSSR` v1 wire bytes with trailing SHA-256 checksum.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut body = CanonicalEncoder::new();
        encode_v1_body(self, &mut body);
        wrap_fssr_frame(FSSR_VERSION_V1, &body.finish())
    }
}

impl ScenarioReceiptWireV2 {
    /// Construct a v2 durable wire receipt directly from a verified cold scenario result.
    #[must_use]
    pub fn from_verification(v: &ColdScenarioVerification, upstream_bead_link: &str) -> Self {
        let explicitly_blocked =
            matches!(v.disposition, ScenarioDisposition::ExplicitlyBlocked { .. });
        let priced_recovery_count: u32 = v
            .projection_differences
            .iter()
            .map(|d| d.priced_recovery_handles.len() as u32)
            .sum();
        Self {
            v1: ScenarioReceiptWireV1 {
                scenario_id: v.scenario_id.clone(),
                branch_id: v.branch_id.clone(),
                session_id: v.session_id.clone(),
                verified_root_digest: v.verified_root_digest,
                head_batch_digest: v.head_batch_digest,
                generations_digest: v.generations_digest,
                canonical_decision_digest: v.canonical_decision_digest,
                warnings_preserved: v.critical_warnings_preserved as u32,
                unknowns_preserved: v.unknowns_preserved as u32,
                authorized_commits: v.authorized_commits as u32,
                explicitly_blocked,
            },
            legacy_alias: v.legacy_alias.clone(),
            title_digest: v.title_digest.clone(),
            principal_diffs_justified: v.projection_differences.len() as u32,
            priced_recovery_count,
            upstream_bead_link: upstream_bead_link.to_owned(),
        }
    }

    /// Encode as `FSSR` v2 wire bytes with trailing SHA-256 checksum.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut body = CanonicalEncoder::new();
        encode_v1_body(&self.v1, &mut body);
        body.text(&self.legacy_alias);
        body.text(&self.title_digest);
        body.u64(u64::from(self.principal_diffs_justified));
        body.u64(u64::from(self.priced_recovery_count));
        body.text(&self.upstream_bead_link);
        wrap_fssr_frame(FSSR_VERSION_V2, &body.finish())
    }
}

fn encode_v1_body(v1: &ScenarioReceiptWireV1, enc: &mut CanonicalEncoder) {
    enc.text(&v1.scenario_id);
    enc.text(&v1.branch_id);
    enc.text(&v1.session_id);
    v1.verified_root_digest.encode_canonical(enc);
    v1.head_batch_digest.encode_canonical(enc);
    v1.generations_digest.encode_canonical(enc);
    v1.canonical_decision_digest.encode_canonical(enc);
    enc.u64(u64::from(v1.warnings_preserved));
    enc.u64(u64::from(v1.unknowns_preserved));
    enc.u64(u64::from(v1.authorized_commits));
    enc.bool(v1.explicitly_blocked);
}

fn decode_v1_body(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<ScenarioReceiptWireV1, ScenarioVerifyError> {
    Ok(ScenarioReceiptWireV1 {
        scenario_id: dec_str(dec, "v1.scenario_id")?,
        branch_id: dec_str(dec, "v1.branch_id")?,
        session_id: dec_str(dec, "v1.session_id")?,
        verified_root_digest: dec_digest(dec, "v1.verified_root_digest")?,
        head_batch_digest: dec_digest(dec, "v1.head_batch_digest")?,
        generations_digest: dec_digest(dec, "v1.generations_digest")?,
        canonical_decision_digest: dec_digest(dec, "v1.canonical_decision_digest")?,
        warnings_preserved: u32::try_from(dec_u64(dec, "v1.warnings_preserved")?)
            .map_err(|_| ScenarioVerifyError::wire("warnings_preserved overflow"))?,
        unknowns_preserved: u32::try_from(dec_u64(dec, "v1.unknowns_preserved")?)
            .map_err(|_| ScenarioVerifyError::wire("unknowns_preserved overflow"))?,
        authorized_commits: u32::try_from(dec_u64(dec, "v1.authorized_commits")?)
            .map_err(|_| ScenarioVerifyError::wire("authorized_commits overflow"))?,
        explicitly_blocked: dec_bool(dec, "v1.explicitly_blocked")?,
    })
}

fn wrap_fssr_frame(version: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 2 + 4 + body.len() + 32);
    out.extend_from_slice(&FSSR_MAGIC);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    let checksum = ContentDigest::sha256(&out);
    out.extend_from_slice(&checksum.bytes());
    out
}

/// Versioned fail-closed reader for `FSSR` v1 and v2 durable verification receipts.
pub fn decode_fssr_receipt(bytes: &[u8]) -> Result<DecodedFssrReceipt, ScenarioVerifyError> {
    if bytes.len() < 4 + 2 + 4 + 32 {
        return Err(ScenarioVerifyError::wire("FSSR frame truncated"));
    }
    if bytes[..4] != FSSR_MAGIC {
        return Err(ScenarioVerifyError::wire("FSSR invalid magic"));
    }
    let payload_end = bytes.len() - 32;
    let expected_sum = ContentDigest::sha256(&bytes[..payload_end]);
    if bytes[payload_end..] != expected_sum.bytes() {
        return Err(ScenarioVerifyError::wire("FSSR trailer SHA-256 mismatch"));
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    let declared_len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let body = &bytes[10..payload_end];
    if body.len() != declared_len {
        return Err(ScenarioVerifyError::wire(
            "FSSR declared body length mismatch",
        ));
    }

    let mut dec = CanonicalDecoder::new(body);
    match version {
        FSSR_VERSION_V1 => {
            let v1 = decode_v1_body(&mut dec)?;
            dec.ensure_finished()
                .map_err(|e| ScenarioVerifyError::wire(format!("FSSR v1 trailing bytes: {e}")))?;
            Ok(DecodedFssrReceipt::V1(v1))
        }
        FSSR_VERSION_V2 => {
            let v1 = decode_v1_body(&mut dec)?;
            let legacy_alias = dec_str(&mut dec, "v2.legacy_alias")?;
            let title_digest = dec_str(&mut dec, "v2.title_digest")?;
            let principal_diffs_justified =
                u32::try_from(dec_u64(&mut dec, "v2.principal_diffs_justified")?)
                    .map_err(|_| ScenarioVerifyError::wire("principal_diffs overflow"))?;
            let priced_recovery_count =
                u32::try_from(dec_u64(&mut dec, "v2.priced_recovery_count")?)
                    .map_err(|_| ScenarioVerifyError::wire("priced_recovery overflow"))?;
            let upstream_bead_link = dec_str(&mut dec, "v2.upstream_bead_link")?;
            dec.ensure_finished()
                .map_err(|e| ScenarioVerifyError::wire(format!("FSSR v2 trailing bytes: {e}")))?;
            Ok(DecodedFssrReceipt::V2(ScenarioReceiptWireV2 {
                v1,
                legacy_alias,
                title_digest,
                principal_diffs_justified,
                priced_recovery_count,
                upstream_bead_link,
            }))
        }
        other => Err(ScenarioVerifyError::wire(format!(
            "FSSR unsupported version {other}"
        ))),
    }
}

/// Upgrade an `FSSR` v1 receipt to v2 cleanly with explicit defaults for new v2 fields.
#[must_use]
pub fn upgrade_fssr_v1_to_v2(
    v1: ScenarioReceiptWireV1,
    legacy_alias: impl Into<String>,
    title_digest: impl Into<String>,
    upstream_bead_link: impl Into<String>,
) -> ScenarioReceiptWireV2 {
    ScenarioReceiptWireV2 {
        v1,
        legacy_alias: legacy_alias.into(),
        title_digest: title_digest.into(),
        principal_diffs_justified: 0,
        priced_recovery_count: 0,
        upstream_bead_link: upstream_bead_link.into(),
    }
}

/// Safe checked rollback from `FSSR` v2 to v1, explicitly enumerating every non-default v2 field
/// omitted rather than silently discarding provenance.
#[must_use]
pub fn downgrade_fssr_v2_to_v1_checked(
    v2: &ScenarioReceiptWireV2,
) -> (ScenarioReceiptWireV1, FssrRollbackOmissionReport) {
    let mut omitted = Vec::new();
    if !v2.legacy_alias.is_empty() && v2.legacy_alias != v2.v1.scenario_id {
        omitted.push("legacy_alias".to_owned());
    }
    if !v2.title_digest.is_empty() {
        omitted.push("title_digest".to_owned());
    }
    if v2.principal_diffs_justified != 0 {
        omitted.push("principal_diffs_justified".to_owned());
    }
    if v2.priced_recovery_count != 0 {
        omitted.push("priced_recovery_count".to_owned());
    }
    if !v2.upstream_bead_link.is_empty() {
        omitted.push("upstream_bead_link".to_owned());
    }
    let source_v2_digest = ContentDigest::sha256(&v2.to_wire_bytes());
    (
        v2.v1.clone(),
        FssrRollbackOmissionReport {
            omitted_fields: omitted,
            source_v2_digest,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);
    const BASE_NS: i128 = 1_797_000_000_000_000_000;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("fss-rc48-{label}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf()
    }

    fn load_registries() -> ScenarioRegistries {
        ScenarioRegistries::load_from_repo(&repo_root()).expect("load live registries")
    }

    #[test]
    fn loads_live_registries_with_exact_15_scenarios_14_ops_8_views_and_collisions() {
        let reg = load_registries();
        assert_eq!(reg.north_star_ids.len(), 15);
        assert_eq!(reg.operations.len(), 14);
        assert_eq!(reg.views.len(), 8);
        assert_eq!(reg.collision_resolutions["NS-9"].legacy_id, "NS-9");
        assert_eq!(reg.collision_resolutions["NS-14"].legacy_id, "NS-9");
        assert_eq!(reg.collision_resolutions["NS-10"].legacy_id, "NS-10");
        assert_eq!(reg.collision_resolutions["NS-15"].legacy_id, "NS-10");
        assert_ne!(
            reg.collision_resolutions["NS-9"].title_digest,
            reg.collision_resolutions["NS-14"].title_digest
        );
        assert!(
            reg.effectful_capabilities
                .contains("CAP-AGENT-PLAN-COMMIT-001")
        );
        assert!(reg.effectful_capabilities.contains("CAP-AGENT-CANCEL-001"));
        assert!(
            !reg.effectful_capabilities
                .contains("CAP-AGENT-SESSION-READ-001")
        );
    }

    #[test]
    fn refuses_valid_root_swap_across_ns9_and_ns14_collisions() {
        let reg = load_registries();
        let bundles = build_canonical_15_scenario_bundles(&reg, BASE_NS).expect("build bundles");
        let ns9 = bundles
            .iter()
            .find(|b| b.scenario_id == "NS-9")
            .expect("NS-9");
        let ns14 = bundles
            .iter()
            .find(|b| b.scenario_id == "NS-14")
            .expect("NS-14");

        let tmp = TempDir::new("ns9-ns14-swap");
        let d9 = tmp.0.join("ns9");
        let d14 = tmp.0.join("ns14");
        let r9 = publish_scenario_root(&d9, ns9).expect("publish NS-9");
        let r14 = publish_scenario_root(&d14, ns14).expect("publish NS-14");

        let anchor9 = expected_anchor_for(ns9, r9.published_root_digest);
        let ctx = ColdVerifyContext::cold_auditor("principal:cold-auditor", BASE_NS + 1_000);

        let err = verify_published_scenario_cold(&d14, &r14.slot_name, &anchor9, &reg, &ctx)
            .expect_err("must refuse substituting valid NS-14 root for NS-9");
        assert_eq!(err.code, ERR_SCENARIO_VERIFY_SWAPPED_ROOT);
    }

    #[test]
    fn refuses_omitted_contradiction_pending_effect_expired_lease_writer_race_lost_ack_and_effect_auth()
     {
        let reg = load_registries();
        let bundles = build_canonical_15_scenario_bundles(&reg, BASE_NS).expect("build bundles");
        let base_ns14 = bundles
            .iter()
            .find(|b| b.scenario_id == "NS-14")
            .expect("NS-14")
            .clone();
        let ctx = ColdVerifyContext::cold_auditor("principal:cold-auditor", BASE_NS + 1_000);

        // 1. Omit contradiction from projection
        {
            let tmp = TempDir::new("omit-contra");
            let mut b = base_ns14.clone();
            for p in b.projections.values_mut() {
                p.surfaced_contradictions.clear();
            }
            let r = publish_scenario_root(&tmp.0, &b).expect("pub");
            let a = expected_anchor_for(&b, r.published_root_digest);
            let err = verify_published_scenario_cold(&tmp.0, &r.slot_name, &a, &reg, &ctx)
                .expect_err("omitted contradiction must fail");
            assert_eq!(err.code, ERR_SCENARIO_VERIFY_OMITTED_CONTRADICTION);
        }

        // 2. Omit indeterminate effect from projection
        {
            let tmp = TempDir::new("omit-eff");
            let mut b = base_ns14.clone();
            for p in b.projections.values_mut() {
                p.surfaced_indeterminate_effects.clear();
            }
            let r = publish_scenario_root(&tmp.0, &b).expect("pub");
            let a = expected_anchor_for(&b, r.published_root_digest);
            let err = verify_published_scenario_cold(&tmp.0, &r.slot_name, &a, &reg, &ctx)
                .expect_err("omitted indeterminate effect must fail");
            assert_eq!(err.code, ERR_SCENARIO_VERIFY_OMITTED_EFFECT);
        }

        // 3. Expire one lease
        {
            let tmp = TempDir::new("exp-lease");
            let mut b = base_ns14.clone();
            b.leases[1].expires_at_ns = BASE_NS; // expired before BASE_NS + 1_000
            let r = publish_scenario_root(&tmp.0, &b).expect("pub");
            let a = expected_anchor_for(&b, r.published_root_digest);
            let err = verify_published_scenario_cold(&tmp.0, &r.slot_name, &a, &reg, &ctx)
                .expect_err("expired lease must fail");
            assert_eq!(err.code, ERR_SCENARIO_VERIFY_EXPIRED_LEASE);
        }

        // 4. Race two writers
        {
            let tmp = TempDir::new("race-writers");
            let mut b = base_ns14.clone();
            let rival = WriterCommitRecord {
                writer_id: "principal:rival-writer".to_owned(),
                fence_epoch: b.leases[0].fence_epoch,
                lease_id: b.leases[0].lease_id.clone(),
                commit_digest: ContentDigest::sha256(b"rival-commit"),
                authorized: true,
            };
            b.writer_commits.push(rival);
            let r = publish_scenario_root(&tmp.0, &b).expect("pub");
            let a = expected_anchor_for(&b, r.published_root_digest);
            let err = verify_published_scenario_cold(&tmp.0, &r.slot_name, &a, &reg, &ctx)
                .expect_err("racing writers must fail");
            assert_eq!(err.code, ERR_SCENARIO_VERIFY_WRITER_RACE);
        }

        // 5. Second dispatch after lost acknowledgment
        {
            let tmp = TempDir::new("lost-ack-retry");
            let mut b = base_ns14.clone();
            b.indeterminate_effects[0].dispatch_attempts = 2;
            let r = publish_scenario_root(&tmp.0, &b).expect("pub");
            let a = expected_anchor_for(&b, r.published_root_digest);
            let err = verify_published_scenario_cold(&tmp.0, &r.slot_name, &a, &reg, &ctx)
                .expect_err("second attempt after lost ACK must fail");
            assert_eq!(err.code, ERR_SCENARIO_VERIFY_LOST_ACK_RETRY);
        }

        // 6. Effect authority carried in handoff
        {
            let tmp = TempDir::new("effect-in-handoff");
            let mut b = base_ns14.clone();
            b.handoff_capabilities
                .insert("CAP-AGENT-PLAN-COMMIT-001".to_owned());
            let r = publish_scenario_root(&tmp.0, &b).expect("pub");
            let a = expected_anchor_for(&b, r.published_root_digest);
            let err = verify_published_scenario_cold(&tmp.0, &r.slot_name, &a, &reg, &ctx)
                .expect_err("effect capability in handoff must fail");
            assert_eq!(err.code, ERR_SCENARIO_VERIFY_EFFECT_AUTH);
        }

        // 7. Private cache / conversational context consulted
        {
            let tmp = TempDir::new("private-ctx");
            let mut b = base_ns14.clone();
            b.consults_private_cache_or_conversation = true;
            let r = publish_scenario_root(&tmp.0, &b).expect("pub");
            let a = expected_anchor_for(&b, r.published_root_digest);
            let err = verify_published_scenario_cold(&tmp.0, &r.slot_name, &a, &reg, &ctx)
                .expect_err("private cache consultation must fail");
            assert_eq!(err.code, ERR_SCENARIO_VERIFY_PRIVATE_CTX);
        }
    }

    #[test]
    fn full_15_scenario_matrix_and_fssr_v1_v2_migration_and_rollback() {
        let reg = load_registries();
        let tmp = TempDir::new("full-15-matrix");
        let report =
            run_full_15_scenario_cold_matrix(&tmp.0, &reg, BASE_NS, "principal:cold-auditor-99")
                .expect("full 15-scenario cold matrix");

        assert_eq!(report.scenario_counters.len(), 15);
        assert_eq!(report.operation_counters.len(), 14);
        assert_eq!(report.view_counters.len(), 8);
        assert_eq!(report.substitution_refusals.len(), 15);
        assert_eq!(report.leaked_obligations, 0);

        for (id, sc) in &report.scenario_counters {
            assert_eq!(sc.refused_substitutions, 1, "scenario {id} swap test");
            assert_eq!(
                sc.positive_reads + sc.explicit_blockers,
                1,
                "scenario {id} disposition"
            );
            assert!(sc.authorized_commits <= 1, "scenario {id} commit bound");
        }
        assert_eq!(
            report.scenario_counters["NS-14"].explicit_blockers, 1,
            "NS-14 honestly reports upstream RC-29 blocker distinct from failed join"
        );
        assert_eq!(report.scenario_counters["NS-9"].positive_reads, 1);

        // FSSR v1 <-> v2 migration and checked rollback
        let ns14_ver = &report.verified_scenarios["NS-14"];
        let v2 = ScenarioReceiptWireV2::from_verification(ns14_ver, "RC-29");
        let v2_bytes = v2.to_wire_bytes();
        assert_eq!(
            decode_fssr_receipt(&v2_bytes).expect("decode v2"),
            DecodedFssrReceipt::V2(v2.clone())
        );

        let (v1, omissions) = downgrade_fssr_v2_to_v1_checked(&v2);
        assert!(
            omissions
                .omitted_fields
                .contains(&"legacy_alias".to_owned())
        );
        assert!(
            omissions
                .omitted_fields
                .contains(&"title_digest".to_owned())
        );
        assert!(
            omissions
                .omitted_fields
                .contains(&"principal_diffs_justified".to_owned())
        );
        assert!(
            omissions
                .omitted_fields
                .contains(&"upstream_bead_link".to_owned())
        );
        let v1_bytes = v1.to_wire_bytes();
        assert_eq!(
            decode_fssr_receipt(&v1_bytes).expect("decode v1"),
            DecodedFssrReceipt::V1(v1.clone())
        );
        let upgraded = upgrade_fssr_v1_to_v2(v1, "NS-9", &ns14_ver.title_digest, "RC-29");
        assert_eq!(upgraded.v1.scenario_id, "NS-14");
        assert_eq!(upgraded.legacy_alias, "NS-9");

        // Tampered trailer must fail closed
        let mut corrupt = v2_bytes;
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        assert_eq!(
            decode_fssr_receipt(&corrupt)
                .expect_err("corrupt trailer")
                .code,
            ERR_SCENARIO_VERIFY_WIRE
        );
    }
}
