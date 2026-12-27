#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Compact agent wire envelopes (`<= 4,096 B` for `session.open`/`orient`, `<= 1,536 B` for
//! `pulse`), `ContractBasis` digest elision after `session.open`, `SemanticCompressionReceipt`
//! preservation guarantees, and `AgentResponseEnvelope` wrapping for `fss doctor` (`RC-10`).
//!
//! Semantic plane: `"support"` (bounded projection over already-compiled
//! `DeploymentOrientation` / `AgentResponseEnvelope` values with no effect authority).

use fss_core::{
    AgentResponseEnvelope, AgentView, BudgetVector, Completeness, ContentDigest, ContractBasis,
    ExecutionBoundary, KnowledgeState, LedgerAnchor, PrincipalId, ResponseOutcome,
    ResponseSafeRetry, ResponseTaskState, TimestampNs,
};
use fss_reference::agent_orient::{
    DeploymentOrientation, DeploymentSnapshot, StandingCoverage, ZoneCoverageState,
};
use fss_reference::doctor::DoctorVerdict;

use crate::agent_json;
use crate::compact_replay::{FullAnswer, Profile};
use crate::json_output::{array, object, string, strings};

/// Explicit additive schema identifier for compact orientation projections (`RC-80`).
/// Keeps `fss.agent_response_envelope.v1` strict (40 required fields, closed) while allowing
/// cold consumers to discriminate and validate compact replies before paying to hydrate.
pub const COMPACT_RESPONSE_ENVELOPE_SCHEMA: &str = "fss.agent_response_compact_envelope.v1";
/// Maximum compact envelope byte budget for `session.open` and `orient` (`brief`/`epistemic_map`).
pub const COMPACT_ENVELOPE_MAX_BYTES: usize = 4_096;
/// Maximum compact envelope byte budget for `pulse` heartbeat projections.
pub const COMPACT_PULSE_MAX_BYTES: usize = 1_536;
/// Stable error identity when final UTF-8 compact wire bytes exceed the declared wire ceiling (`RC-80`).
pub const ERR_COMPACT_WIRE_OVER_BUDGET: &str = "ERR-AGENT-COMPACT-WIRE-OVER-BUDGET-001";
/// Capability registry identity for deployment diagnosis (`AOP-014`).
pub const CAPABILITY_DOCTOR: &str = "CAP-REPAIR-PREPARE-001";

/// Controls whether the full 7-digest `ContractBasis` object is emitted inline (only on
/// `session.open`) or replaced by its canonical `contractBasisDigest` plus a priced hydration
/// handle (on `orient`, `pulse`, `follow`, and `query`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BasisEmissionMode {
    /// First turn of a session (`session.open`): emit full 7-digest `contractBasis` AND digest.
    FullOnceWithDigest,
    /// Subsequent turns (`orient`, `pulse`, `follow`, `query`): emit `contractBasisDigest` only.
    DigestOnlyWithHydration,
}

/// Metadata required to render a compact wire projection of an already-compiled orientation.
pub struct CompactOrientInput<'a> {
    /// Registered operation ID (`"AOP-001"` for `session.open`, `"AOP-003"` for `session.orient`).
    pub operation_id: &'static str,
    /// Principal audit label.
    pub principal: &'a PrincipalId,
    /// Optional bound durable session ID.
    pub session_id: Option<&'a str>,
    /// Optional durable workspace revision.
    pub workspace_revision: Option<u64>,
    /// Compiled orientation snapshot.
    pub orientation: &'a DeploymentOrientation,
    /// Exact native JSON before transport framing, used to bind and price the withheld answer.
    pub full_envelope: &'a str,
    /// The original explicit orientation limit. None preserves target-then-maximum negotiation.
    pub budget_tokens: Option<u64>,
    /// SHA-256 digest of the full `fss.situation_capsule.v1` payload.
    pub full_payload_digest: ContentDigest,
    /// Whether to emit full 7-digest `contractBasis` (`session.open`) or digest-only (`orient`).
    pub basis_mode: BasisEmissionMode,
    /// Optional extra warnings appended by session/workspace drift checks.
    pub extra_warnings: &'a [String],
}

fn coverage_summary(orientation: &DeploymentOrientation) -> (&'static str, bool, Vec<String>) {
    let Some(assessment) = &orientation.coverage else {
        return (
            "uncertified",
            false,
            vec!["no_coverage_witness_retained".to_owned()],
        );
    };
    let complete = assessment.complete();
    let any_covered = assessment
        .zones
        .iter()
        .any(|z| z.state == ZoneCoverageState::Covered);
    let status = if complete {
        "complete_for_declared_domain"
    } else if any_covered {
        "bounded_partial"
    } else {
        "not_observable"
    };
    let absence_certified = complete
        && fss_reference::agent_orient::world_absence::all_absences_certified(
            &orientation.certified_absences,
        );
    (status, absence_certified, assessment.gaps())
}

fn compact_anchor_json(anchor: &LedgerAnchor) -> String {
    object(&[
        ("site", string(&anchor.site_lineage)),
        ("epoch", anchor.ledger_epoch.to_string()),
        ("seq", anchor.commit_sequence.to_string()),
        ("root", string(&anchor.state_root.to_text())),
    ])
}

/// One daemon sample can identify its historical detail by the complete
/// evidence digest. Keep the current knowledge state explicit. Multiple gaps,
/// exclusions and other coverage sources need their original explanations.
fn native_pulse_gap(orientation: &DeploymentOrientation) -> Option<String> {
    let [zone] = orientation.coverage.as_ref()?.zones.as_slice() else {
        return None;
    };
    if zone.state != ZoneCoverageState::NotObservable
        || zone.native_exclusion.is_some()
        || !zone.health_conflicts.is_empty()
        || !zone.calibration_invalidations.is_empty()
        || zone.gaps.len() != 1
    {
        return None;
    }
    Some(format!(
        "{} {} {}. Current activity unknown. {}",
        zone.sensor_id.as_deref()?,
        zone.zone_id,
        zone.state.as_str(),
        zone.native_sample?,
    ))
}

fn combined_warnings(full: &[String], extra: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(full.len() + extra.len());
    for w in full.iter().chain(extra.iter()) {
        if !out.contains(w) {
            out.push(w.clone());
        }
    }
    out
}

struct RefusalContent<'a> {
    warnings: Vec<&'a str>,
    contradictions: &'a [String],
    worlds: &'a [&'a str],
    obligations: &'a [&'a str],
    indeterminate: &'a [&'a str],
    omitted: usize,
    include_hint: bool,
    safety_withheld: bool,
}

/// An exact replay has to pass the independent reader's safety comparison.
/// Spend the remaining space on the original strings before diagnostic prose.
/// The typed stop and the hydration handle are present in every rendering.
fn fit_refusal<'a>(
    mut content: RefusalContent<'a>,
    diagnostic: &'a str,
    cap: usize,
    render: impl Fn(&RefusalContent<'_>) -> String,
) -> Result<String, Box<dyn std::error::Error>> {
    // Up to three groups. Keep complete identity lists or count them as
    // withheld. A shortened list could look like a smaller set of duties.
    loop {
        for message in [Some(diagnostic), Some(ERR_COMPACT_WIRE_OVER_BUDGET), None] {
            content.include_hint = message.is_some();
            content.warnings.extend(message);
            let wire = render(&content);
            if wire.len() <= cap {
                return Ok(wire);
            }
            if message.is_some() {
                content.warnings.pop();
            }
        }
        if !content.worlds.is_empty() {
            content.omitted = content.omitted.saturating_add(content.worlds.len());
            content.worlds = &[];
        } else if !content.obligations.is_empty() || !content.indeterminate.is_empty() {
            content.omitted = content
                .omitted
                .saturating_add(content.obligations.len())
                .saturating_add(content.indeterminate.len());
            content.obligations = &[];
            content.indeterminate = &[];
        } else {
            break;
        }
    }
    content.safety_withheld = true;
    content.omitted = content
        .omitted
        .saturating_add(content.warnings.len())
        .saturating_add(content.contradictions.len());
    content.warnings.clear();
    content.warnings.push(ERR_COMPACT_WIRE_OVER_BUDGET);
    content.contradictions = &[];
    let wire = render(&content);
    if wire.len() <= cap {
        return Ok(wire);
    }
    Err(fss_core::ContractError::BudgetExhausted.into())
}

/// Renders a bounded compact wire envelope for `session.open` (`<= 4,096 B`),
/// `orient` / `session.orient` (`<= 4,096 B`), or `pulse` (`<= 1,536 B`).
///
/// If protected context cannot fit, return a refusal with the retained counts
/// and either a price for the exact full answer or a reason to resnapshot.
/// Only a successful projection can serve as compact decision context.
pub fn render_compact_orientation(
    input: &CompactOrientInput<'_>,
) -> Result<String, Box<dyn std::error::Error>> {
    render_compact_with_warnings(input, &input.orientation.warnings)
}

/// Root-aware reads may add a search notice after compiling the orientation.
/// These warnings are part of the priced answer and mandatory on replay.
pub(crate) fn render_compact_with_warnings(
    input: &CompactOrientInput<'_>,
    full_warnings: &[String],
) -> Result<String, Box<dyn std::error::Error>> {
    let orientation = input.orientation;
    let capsule = orientation.capsule();
    let basis = &capsule.contract_basis;
    let basis_digest = basis.basis_digest();
    let full_answer = FullAnswer::from(input.full_envelope);
    let full_response_digest = full_answer.digest;
    let decision_fp = capsule.decision_fingerprint()?;
    let receipt = &orientation.publication.compression_receipt;
    let receipt_digest = receipt.output_digest;
    let profile = match input.basis_mode {
        BasisEmissionMode::FullOnceWithDigest => Profile::Open,
        _ if orientation.view == AgentView::Pulse => Profile::Pulse,
        _ => Profile::Orient,
    };
    let durable = input.session_id.is_some() || input.operation_id != "AOP-003";
    let project = |fields| {
        crate::compact_replay::projection(
            fields,
            full_answer,
            input.budget_tokens,
            durable,
            profile,
        )
    };

    let (cov_status, absence_certified, cov_gaps) = coverage_summary(orientation);
    let warnings = combined_warnings(full_warnings, input.extra_warnings);
    let all_worlds: Vec<&fss_core::PossibleWorld> = capsule
        .frame
        .world_envelope
        .alternatives
        .iter()
        .chain(capsule.frame.world_envelope.adversarial_residuals.iter())
        .collect();
    let protected_world_ids: Vec<&str> = all_worlds.iter().map(|w| w.world_id.as_str()).collect();
    let obligation_ids: Vec<&str> = capsule.obligations.iter().map(|id| id.as_str()).collect();
    let indeterminate_ids: Vec<&str> = orientation
        .indeterminate_effects
        .iter()
        .map(|id| id.as_str())
        .collect();
    let refusal = || RefusalContent {
        warnings: warnings.iter().map(String::as_str).collect(),
        contradictions: &orientation.contradictions,
        worlds: &protected_world_ids,
        obligations: &obligation_ids,
        indeterminate: &indeterminate_ids,
        omitted: receipt.omitted_classes.len().saturating_add(cov_gaps.len()),
        include_hint: true,
        safety_withheld: false,
    };
    let project_refusal = |fields, content: &RefusalContent<'_>| {
        // Only supplemental diagnostics can be absent from a replayable
        // original. A durable request already requires a fresh snapshot.
        if content.safety_withheld
            && !durable
            && (!full_warnings.is_empty() || !orientation.contradictions.is_empty())
        {
            profile.require_full_view(fields)
        } else {
            project(fields)
        }
    };

    if profile == Profile::Pulse {
        // Both renderings carry the same number of protected items. Price the
        // native UTF-8 document before adding CLI or transport framing.
        let affordance_ids: Vec<&str> = capsule.frame.next.iter().map(String::as_str).collect();
        let compact_receipt = object(&[
            ("digest", string(&receipt_digest.to_text())),
            ("stop", string(receipt.stop_reason.as_str())),
            ("fullBytes", input.full_envelope.len().to_string()),
            ("protectedWorlds", protected_world_ids.len().to_string()),
            (
                "contradictions",
                orientation.contradictions.len().to_string(),
            ),
            ("coverageGaps", cov_gaps.len().to_string()),
            ("obligations", obligation_ids.len().to_string()),
            ("warnings", warnings.len().to_string()),
            ("omittedClasses", receipt.omitted_classes.len().to_string()),
        ]);
        let pulse = |gaps: &[String]| {
            let mut fields = vec![
                ("schema", string(COMPACT_RESPONSE_ENVELOPE_SCHEMA)),
                ("wireProfile", string("compact_pulse")),
                ("op", string(input.operation_id)),
                ("outcome", string("ok")),
                ("principalId", string(input.principal.as_str())),
                ("view", string(orientation.view.id())),
                ("contractBasisDigest", string(&basis_digest.to_text())),
                ("anchor", compact_anchor_json(&capsule.anchor)),
                (
                    "epistemicState",
                    string(orientation.epistemic_state.as_str()),
                ),
                ("completeness", string(capsule.completeness.as_str())),
                ("decisionFingerprint", string(&decision_fp.to_text())),
                (
                    "payloadDigest",
                    string(&input.full_payload_digest.to_text()),
                ),
                ("coverageStatus", string(cov_status)),
                ("absenceCertified", absence_certified.to_string()),
                ("coverageGaps", strings(gaps)),
                ("protectedWorlds", strings(&protected_world_ids)),
                ("contradictions", strings(&orientation.contradictions)),
                ("obligations", strings(&obligation_ids)),
                ("indeterminate", strings(&indeterminate_ids)),
                ("warnings", strings(&warnings)),
                ("affordances", strings(&affordance_ids)),
                ("compressionReceipt", compact_receipt.clone()),
            ];
            if let Some(sid) = input.session_id {
                fields.insert(5, ("sessionId", string(sid)));
            }
            project(fields)
        };
        let wire = pulse(&cov_gaps);
        if wire.len() <= COMPACT_PULSE_MAX_BYTES {
            return Ok(wire);
        }
        // Prefer the detailed sample whenever it fits. Only a replayable
        // stateless read can defer historical detail to a priced full answer.
        if !durable
            && input.full_envelope.len() <= fss_core::json_input::MAX_MCP_TOOL_OUTPUT_BYTES
            && let Some(gap) = native_pulse_gap(orientation)
        {
            let compact = pulse(&[gap]);
            if compact.len() <= COMPACT_PULSE_MAX_BYTES {
                return Ok(compact);
            }
        }
        let refusal_warning = format!(
            "{ERR_COMPACT_WIRE_OVER_BUDGET}: {}B>{COMPACT_PULSE_MAX_BYTES}B (w={},g={},c={},o={}). Read hydration key.",
            wire.len(),
            protected_world_ids.len(),
            cov_gaps.len(),
            orientation.contradictions.len(),
            obligation_ids.len(),
        );
        let build_pulse_refusal = |content: &RefusalContent<'_>| {
            let refusal_receipt = object(&[
                ("digest", string(&receipt_digest.to_text())),
                ("stop", string(ERR_COMPACT_WIRE_OVER_BUDGET)),
                ("fullBytes", input.full_envelope.len().to_string()),
                ("protectedWorlds", content.worlds.len().to_string()),
                ("contradictions", content.contradictions.len().to_string()),
                ("coverageGaps", "0".to_owned()),
                ("obligations", content.obligations.len().to_string()),
                ("warnings", content.warnings.len().to_string()),
                ("omittedClasses", content.omitted.to_string()),
            ]);
            let hint = content.include_hint.then_some("orient.full_reply");
            let mut refusal_fields: Vec<(&str, String)> = vec![
                ("schema", string(COMPACT_RESPONSE_ENVELOPE_SCHEMA)),
                ("wireProfile", string("compact_pulse")),
                ("op", string(input.operation_id)),
                ("outcome", string("refused")),
                ("principalId", string(input.principal.as_str())),
                ("view", string(orientation.view.id())),
                ("contractBasisDigest", string(&basis_digest.to_text())),
                ("anchor", compact_anchor_json(&capsule.anchor)),
                (
                    "epistemicState",
                    string(orientation.epistemic_state.as_str()),
                ),
                ("completeness", string("bounded")),
                ("decisionFingerprint", string(&decision_fp.to_text())),
                (
                    "payloadDigest",
                    string(&input.full_payload_digest.to_text()),
                ),
                ("coverageStatus", string(cov_status)),
                ("absenceCertified", absence_certified.to_string()),
                ("coverageGaps", "[]".to_owned()),
                ("protectedWorlds", strings(content.worlds)),
                ("contradictions", strings(content.contradictions)),
                ("obligations", strings(content.obligations)),
                ("indeterminate", strings(content.indeterminate)),
                ("warnings", strings(&content.warnings)),
                ("affordances", strings(hint)),
                ("compressionReceipt", refusal_receipt),
            ];
            if let Some(sid) = input.session_id {
                refusal_fields.insert(5, ("sessionId", string(sid)));
            }
            project_refusal(refusal_fields, content)
        };
        return fit_refusal(
            refusal(),
            &refusal_warning,
            COMPACT_PULSE_MAX_BYTES,
            build_pulse_refusal,
        );
    }

    // Compact brief / session.open / orient projection (<= 4,096 bytes)
    let compact_worlds: Vec<String> = all_worlds
        .iter()
        .map(|w| {
            object(&[
                ("id", string(&w.world_id)),
                ("protected", w.protected.to_string()),
            ])
        })
        .collect();
    let compact_affordances: Vec<String> = capsule
        .affordances
        .iter()
        .take(8)
        .map(|a| {
            object(&[
                ("id", string(&a.affordance_id)),
                ("op", string(&a.operation)),
                ("class", string(a.class.as_str())),
            ])
        })
        .collect();
    let salient_events: Vec<String> = orientation
        .hydration
        .iter()
        .take(6)
        .map(|slot| {
            object(&[
                ("id", string(slot.event_id.as_str())),
                ("state", string(slot.physical_state.as_str())),
                ("handle", string(&slot.handle)),
            ])
        })
        .collect();

    let compression_receipt = object(&[
        ("schema", string("fss.semantic_compression_receipt.v1")),
        ("receiptId", string(&receipt.receipt_id)),
        ("receiptDigest", string(&receipt_digest.to_text())),
        ("stopReason", string(receipt.stop_reason.as_str())),
        ("fullEnvelopeBytes", input.full_envelope.len().to_string()),
        ("omittedClasses", receipt.omitted_classes.len().to_string()),
        (
            "preservedProtectedWorlds",
            protected_world_ids.len().to_string(),
        ),
        (
            "preservedContradictions",
            orientation.contradictions.len().to_string(),
        ),
        ("preservedCoverageGaps", cov_gaps.len().to_string()),
        ("preservedObligations", obligation_ids.len().to_string()),
        ("preservedWarnings", warnings.len().to_string()),
    ]);

    let payload = object(&[
        ("capsuleId", string(&capsule.capsule_id)),
        ("revision", capsule.revision.to_string()),
        ("coverageStatus", string(cov_status)),
        ("absenceClaimsCertified", absence_certified.to_string()),
        ("coverageGaps", strings(&cov_gaps)),
        ("protectedWorlds", array(&compact_worlds)),
        ("salientEvents", array(&salient_events)),
        ("contradictions", strings(&orientation.contradictions)),
        ("obligations", strings(&obligation_ids)),
        ("indeterminateEffects", strings(&indeterminate_ids)),
        ("affordances", array(&compact_affordances)),
    ]);

    let mut fields: Vec<(&str, String)> = vec![
        ("schema", string(COMPACT_RESPONSE_ENVELOPE_SCHEMA)),
        ("wireProfile", string("compact")),
        ("fullSchema", string(AgentResponseEnvelope::SCHEMA)),
        (
            "fullResponseDigest",
            string(&full_response_digest.to_text()),
        ),
        ("operationId", string(input.operation_id)),
        ("outcome", string("ok")),
        ("principalId", string(input.principal.as_str())),
        ("sessionId", agent_json::optional_string(input.session_id)),
        ("missionId", string(capsule.mission_id.as_str())),
        (
            "workspaceRevision",
            input
                .workspace_revision
                .map_or_else(|| "null".to_owned(), |r| r.to_string()),
        ),
        ("effectiveViewId", string(orientation.view.id())),
        ("contractBasisDigest", string(&basis_digest.to_text())),
    ];
    if profile == Profile::Open {
        fields.push(("contractBasis", agent_json::contract_basis(basis)));
    }
    fields.extend([
        ("anchor", compact_anchor_json(&capsule.anchor)),
        (
            "epistemicState",
            string(orientation.epistemic_state.as_str()),
        ),
        ("completeness", string(capsule.completeness.as_str())),
        ("warnings", strings(&warnings)),
        ("contradictions", strings(&orientation.contradictions)),
        ("payloadSchema", string("fss.situation_capsule.v1")),
        (
            "payloadDigest",
            string(&input.full_payload_digest.to_text()),
        ),
        ("decisionFingerprint", string(&decision_fp.to_text())),
        ("compressionReceipt", compression_receipt),
        ("payload", payload),
    ]);

    let wire = project(fields);
    if wire.len() <= COMPACT_ENVELOPE_MAX_BYTES {
        return Ok(wire);
    }
    let refusal_warning = format!(
        "{ERR_COMPACT_WIRE_OVER_BUDGET} Compact envelope exceeds the {COMPACT_ENVELOPE_MAX_BYTES} B cap \
         ({} UTF-8 B, {} worlds, {} gaps, {} contradictions, {} obligations, {} warnings). \
         Check the fullCapsule handle before requesting the full view.",
        wire.len(),
        protected_world_ids.len(),
        cov_gaps.len(),
        orientation.contradictions.len(),
        obligation_ids.len(),
        warnings.len(),
    );
    let build_refusal = |content: &RefusalContent<'_>| {
        let refusal_receipt = object(&[
            ("schema", string("fss.semantic_compression_receipt.v1")),
            ("receiptId", string(&receipt.receipt_id)),
            ("receiptDigest", string(&receipt_digest.to_text())),
            ("stopReason", string(ERR_COMPACT_WIRE_OVER_BUDGET)),
            ("fullEnvelopeBytes", input.full_envelope.len().to_string()),
            ("omittedClasses", content.omitted.to_string()),
            ("preservedProtectedWorlds", content.worlds.len().to_string()),
            (
                "preservedContradictions",
                content.contradictions.len().to_string(),
            ),
            ("preservedCoverageGaps", "0".to_owned()),
            (
                "preservedObligations",
                content.obligations.len().to_string(),
            ),
            ("preservedWarnings", content.warnings.len().to_string()),
        ]);
        let worlds = if content.worlds.is_empty() {
            "[]".to_owned()
        } else {
            array(&compact_worlds)
        };
        let refusal_payload = object(&[
            ("capsuleId", string(&capsule.capsule_id)),
            ("revision", capsule.revision.to_string()),
            ("coverageStatus", string(cov_status)),
            ("absenceClaimsCertified", absence_certified.to_string()),
            ("coverageGaps", "[]".to_owned()),
            ("protectedWorlds", worlds),
            ("salientEvents", "[]".to_owned()),
            ("contradictions", strings(content.contradictions)),
            ("obligations", strings(content.obligations)),
            ("indeterminateEffects", strings(content.indeterminate)),
            ("affordances", "[]".to_owned()),
        ]);
        let refusal_fields = vec![
            ("schema", string(COMPACT_RESPONSE_ENVELOPE_SCHEMA)),
            ("wireProfile", string("compact")),
            ("fullSchema", string(AgentResponseEnvelope::SCHEMA)),
            (
                "fullResponseDigest",
                string(&full_response_digest.to_text()),
            ),
            ("operationId", string(input.operation_id)),
            ("outcome", string("refused")),
            ("principalId", string(input.principal.as_str())),
            ("sessionId", agent_json::optional_string(input.session_id)),
            ("missionId", string(capsule.mission_id.as_str())),
            (
                "workspaceRevision",
                input
                    .workspace_revision
                    .map_or_else(|| "null".to_owned(), |r| r.to_string()),
            ),
            ("effectiveViewId", string(orientation.view.id())),
            ("contractBasisDigest", string(&basis_digest.to_text())),
            ("anchor", compact_anchor_json(&capsule.anchor)),
            (
                "epistemicState",
                string(orientation.epistemic_state.as_str()),
            ),
            ("completeness", string("bounded")),
            ("warnings", strings(&content.warnings)),
            ("contradictions", strings(content.contradictions)),
            ("payloadSchema", string("fss.situation_capsule.v1")),
            (
                "payloadDigest",
                string(&input.full_payload_digest.to_text()),
            ),
            ("decisionFingerprint", string(&decision_fp.to_text())),
            ("compressionReceipt", refusal_receipt),
            ("payload", refusal_payload),
        ];
        project_refusal(refusal_fields, content)
    };
    fit_refusal(
        refusal(),
        &refusal_warning,
        COMPACT_ENVELOPE_MAX_BYTES,
        build_refusal,
    )
}

/// Compatibility projection for the original CLI `--envelope` option.
pub fn wrap_doctor_in_agent_response_envelope(
    doctor_json: &str,
    verdict: Option<DoctorVerdict>,
    site_lineage: &str,
    principal: &PrincipalId,
    request_digest: ContentDigest,
    created_at_ns: TimestampNs,
) -> Result<String, Box<dyn std::error::Error>> {
    render_doctor_response(
        doctor_json,
        verdict,
        site_lineage,
        principal,
        request_digest,
        created_at_ns,
        None,
    )
}

/// Only keep the commitments and unresolved identities from each bounded read.
/// In particular, never bring receipt bodies, destination addresses or media into Doctor.
#[derive(PartialEq)]
pub(crate) struct DoctorBasis {
    pub(crate) anchor: LedgerAnchor,
    effect_binding: ContentDigest,
    standing: StandingCoverage,
    unresolved: Vec<String>,
}

impl From<DeploymentSnapshot> for DoctorBasis {
    fn from(snapshot: DeploymentSnapshot) -> Self {
        let unresolved = snapshot
            .open_obligations()
            .into_iter()
            .map(|obligation| obligation.obligation_id.as_str().to_owned())
            .collect();
        Self {
            anchor: snapshot.anchor,
            effect_binding: snapshot.effect_journal_digest,
            standing: snapshot.standing_coverage,
            unresolved,
        }
    }
}

struct DoctorObservation<'a> {
    report: &'a fss_reference::doctor::DoctorReport,
    basis: Option<&'a DoctorBasis>,
    changed: bool,
}

/// A diagnostic read cannot grant CAP-REPAIR-PREPARE-001. Only project stable check
/// vocabulary, never shell commands, raw paths, evidence bytes or suggested repair inputs.
pub(crate) fn doctor_agent_response(
    report: &fss_reference::doctor::DoctorReport,
    principal: &PrincipalId,
    request_digest: ContentDigest,
    before: Option<&DoctorBasis>,
    after: Option<&DoctorBasis>,
) -> Result<String, Box<dyn std::error::Error>> {
    render_doctor_response(
        &report.to_json(),
        Some(report.verdict),
        after.map_or("site:unanchored", |a| &a.anchor.site_lineage),
        principal,
        request_digest,
        TimestampNs(0),
        Some(DoctorObservation {
            report,
            basis: after.filter(|_| before == after),
            changed: before != after || report.possibly_stale,
        }),
    )
}

fn render_doctor_response(
    doctor_json: &str,
    verdict: Option<DoctorVerdict>,
    site_lineage: &str,
    principal: &PrincipalId,
    request_digest: ContentDigest,
    created_at_ns: TimestampNs,
    observation: Option<DoctorObservation<'_>>,
) -> Result<String, Box<dyn std::error::Error>> {
    let basis: ContractBasis = fss_core::reference_contract_basis();
    let report_digest = ContentDigest::sha256(doctor_json.as_bytes());
    let pinned_basis = observation.as_ref().and_then(|obs| obs.basis);
    let pinned = pinned_basis.map(|basis| &basis.anchor);
    let anchor = pinned.cloned().unwrap_or_else(|| LedgerAnchor {
        site_lineage: site_lineage.to_owned(),
        ledger_epoch: 0,
        commit_sequence: 0,
        state_root: report_digest,
        schema_epoch: 1,
        policy_epoch: 1,
        privacy_epoch: 1,
        adapter_registry_epoch: 1,
    });

    let (mut outcome, mut epistemic_state, mut completeness, mut warnings) = match verdict {
        Some(DoctorVerdict::Healthy) => (
            ResponseOutcome::Ok,
            KnowledgeState::Known,
            Completeness::Complete,
            Vec::new(),
        ),
        Some(DoctorVerdict::AttentionRequired) => (
            ResponseOutcome::Partial,
            KnowledgeState::Conflicted,
            Completeness::Partial,
            vec!["doctor reported attention_required; inspect checks before mutating".to_owned()],
        ),
        Some(DoctorVerdict::NotADeployment) => (
            ResponseOutcome::Refused,
            KnowledgeState::NotObservable,
            Completeness::NotObservable,
            vec!["inspected path is not an initialized FSS deployment root".to_owned()],
        ),
        Some(DoctorVerdict::Unreadable) => (
            ResponseOutcome::Error,
            KnowledgeState::Unknown,
            Completeness::Unknown,
            vec!["deployment root could not be read cleanly".to_owned()],
        ),
        None => (
            ResponseOutcome::Ok,
            KnowledgeState::NotObservable,
            Completeness::Bounded,
            vec![
                "no deployment root supplied; reported static installation checks only".to_owned(),
            ],
        ),
    };

    let privacy = agent_json::PrivacyProjection {
        purpose: "read-only deployment health diagnosis (AOP-014)".to_owned(),
        policy_generation_id: format!("privacy-epoch:{}", anchor.privacy_epoch),
        visible_domains: vec!["deployment-health-checks".to_owned()],
        redacted_domains: vec!["media-payloads".to_owned(), "secrets".to_owned()],
    }
    .envelope_json();

    let budgets_json =
        agent_json::budget_summary(&BudgetVector::default(), &BudgetVector::default());

    let short = request_digest.to_text();
    let hex = short.split_once(':').map_or(short.as_str(), |(_, h)| h);
    let decision_fp = ContentDigest::sha256(
        format!(
            "doctor:{}:{}:{}:{}:{}",
            agent_json::evidence_anchor(&anchor),
            anchor.privacy_epoch,
            report_digest.to_text(),
            pinned.is_some(),
            observation.as_ref().is_some_and(|obs| obs.changed)
        )
        .as_bytes(),
    );
    let decision_fp = match pinned_basis {
        Some(basis) if basis.standing != StandingCoverage::Separate => {
            let mut encoded = fss_core::CanonicalEncoder::new();
            encoded.text("fss.doctor_standing_effects.v1");
            encoded.digest(decision_fp);
            encoded.digest(basis.effect_binding);
            ContentDigest::sha256(&encoded.finish())
        }
        _ => decision_fp,
    };
    let mut degradation = Vec::new();
    let (view, schema, payload) = if let Some(ref obs) = observation {
        use fss_core::{
            AgentCognitiveEnvelope, CognitiveAnswerClass, EnvelopeBudget, EnvelopeContinuity,
            EnvelopeCoverage, EnvelopeEpistemic, EnvelopeProposition,
        };
        use fss_reference::doctor::DoctorAffordance;

        if pinned.is_none() {
            warnings.push("Report digest only. No verified deployment anchor. Effect history unknown, reconcile before resending.".to_owned());
        }
        if let Some(basis) = pinned_basis {
            if basis.standing == StandingCoverage::Unavailable {
                warnings.push(
                    "Standing alert history unavailable. Reconcile before resending.".to_owned(),
                );
                if outcome == ResponseOutcome::Ok {
                    outcome = ResponseOutcome::Partial;
                    epistemic_state = KnowledgeState::Unknown;
                    completeness = Completeness::Partial;
                }
            }
            if !basis.unresolved.is_empty() {
                warnings
                    .push("Open obligations require reconciliation before any resend.".to_owned());
            }
        }
        if obs.changed || pinned.is_none() {
            if obs.changed {
                warnings
                    .push("Writer or anchor change observed. Repeat on a stable root.".to_owned());
            }
            if matches!(outcome, ResponseOutcome::Ok | ResponseOutcome::Partial) {
                outcome = ResponseOutcome::Partial;
                epistemic_state = KnowledgeState::Unknown;
                completeness = Completeness::Partial;
            }
        }
        degradation.push("Inspection CPU, elapsed time and I/O cost are unmetered.".to_owned());
        let mut propositions = vec![EnvelopeProposition {
            id: "doctor:verdict".to_owned(),
            statement: format!("Diagnostic verdict: {}", obs.report.verdict.as_str()),
            state: epistemic_state,
            provenance: "derived".to_owned(),
            evidence: Vec::new(),
        }];
        for check in &obs.report.checks {
            let next = match &check.next_affordance {
                Some(DoctorAffordance::Command { action, .. }) => format!(" Suggested: {action}."),
                Some(DoctorAffordance::OwnerDecision { action, .. }) => {
                    format!(" Owner decision: {action}.")
                }
                Some(DoctorAffordance::NotYetAvailable { action, .. }) => {
                    format!(" Unavailable: {action}.")
                }
                None => String::new(),
            };
            propositions.push(EnvelopeProposition {
                id: format!("doctor:{}", check.id),
                statement: format!(
                    "{}: {} ({}).{next}",
                    check.id,
                    check.status,
                    check.severity.as_str()
                ),
                state: if obs.changed || pinned.is_none() {
                    KnowledgeState::Unknown
                } else {
                    KnowledgeState::Known
                },
                provenance: "observed".to_owned(),
                evidence: Vec::new(),
            });
        }
        let invalidators =
            vec!["Writer activity, ledger advance, changed checks or custody.".to_owned()];
        let budget = agent_json::budget(&BudgetVector::default());
        let cognitive = AgentCognitiveEnvelope::new(
            basis.clone(),
            format!("request:doctor:{hex}"),
            format!("response:doctor:{hex}"),
            format!("trace:doctor:{hex}"),
            "doctor",
            "doctor",
            AgentView::Forensic.id(),
            match outcome {
                ResponseOutcome::Refused => CognitiveAnswerClass::Refusal,
                ResponseOutcome::Error => CognitiveAnswerClass::Indeterminate,
                _ => CognitiveAnswerClass::BoundedSummary,
            },
            anchor.clone(),
            EnvelopeEpistemic {
                propositions,
                assumptions: Vec::new(),
                invalidators: invalidators.clone(),
            },
            EnvelopeCoverage {
                authorized_domain: vec!["read-only deployment diagnostics".to_owned()],
                observed_domain: obs.report.checks.iter().map(|c| c.id.clone()).collect(),
                not_observable_domain: vec![
                    "physical activity and continuous source coverage".to_owned(),
                ],
                omitted_count: 0,
                omission_reasons: Vec::new(),
                stop_reason: obs.report.verdict.as_str().to_owned(),
            },
            EnvelopeBudget {
                requested_json: budget.clone(),
                consumed_json: budget.clone(),
                remaining_json: budget,
                degraded_dimensions: degradation.clone(),
                marginal_work_declined: Vec::new(),
            },
            Vec::new(),
            Vec::new(),
            EnvelopeContinuity {
                cursor: None,
                reanchor_triggers: invalidators,
                session_capsule_digest: None,
                unresolved_obligations: pinned_basis
                    .map_or_else(Vec::new, |basis| basis.unresolved.clone()),
            },
            decision_fp.to_text(),
        )?;
        let json = agent_json::cognitive_envelope(&cognitive, &[], &[])
            .ok_or("invalid diagnostic projection")?;
        (AgentView::Forensic, AgentCognitiveEnvelope::SCHEMA, json)
    } else {
        (AgentView::Case, "fss.doctor.v1", doctor_json.to_owned())
    };
    let payload_digest = ContentDigest::sha256(payload.as_bytes());
    let boundary = ExecutionBoundary {
        completed: vec!["Executed read-only deployment doctor checks (AOP-014).".to_owned()],
        not_started: vec!["Any write, lock acquisition, repair, or mutation.".to_owned()],
        possibly_occurred: Vec::new(),
        preserved_truth: vec![
            "Deployment files were inspected read-only with zero mutations.".to_owned(),
        ],
        invalidated: Vec::new(),
    };

    let writer_changed = observation.as_ref().is_some_and(|obs| obs.changed);
    let recovery_class = if writer_changed {
        "refresh_and_retry"
    } else {
        "safe_read_retry"
    };
    let envelope = AgentResponseEnvelope::new(
        basis,
        "doctor",
        format!("request:doctor:{hex}"),
        1,
        principal.as_str(),
        None,
        None,
        format!("trace:doctor:{hex}"),
        anchor,
        None,
        None,
        view,
        Vec::new(),
        privacy,
        outcome,
        None,
        Some(ResponseTaskState::None),
        match verdict {
            Some(DoctorVerdict::AttentionRequired) => {
                Some("ERR-DOCTOR-ATTENTION-REQUIRED-001".to_owned())
            }
            Some(DoctorVerdict::NotADeployment) => {
                Some("ERR-DOCTOR-NOT-A-DEPLOYMENT-001".to_owned())
            }
            Some(DoctorVerdict::Unreadable) => Some("ERR-CLI-RUNTIME-FAILURE-001".to_owned()),
            Some(DoctorVerdict::Healthy) | None => None,
        },
        schema,
        payload,
        payload_digest,
        epistemic_state,
        completeness,
        warnings,
        Vec::new(),
        degradation,
        budgets_json,
        vec![report_digest.to_text()],
        Vec::new(),
        decision_fp,
        None,
        None,
        None,
        None,
        recovery_class,
        ResponseSafeRetry::YesSameRequest,
        writer_changed,
        boundary,
        created_at_ns.0.max(0),
    )?;
    envelope.validate()?;
    agent_json::response_envelope(&envelope, &[])
        .ok_or_else(|| "doctor AgentResponseEnvelope rendering failed".into())
}

/// Checks that an optional `--site <site-id>` CLI filter matches the inspected deployment's
/// `site_lineage`. Returns `Ok(())` if omitted or matching, and an error message on mismatch.
pub fn verify_site_filter(expected_site: Option<&str>, actual_site: &str) -> Result<(), String> {
    if let Some(expected) = expected_site
        && expected != actual_site
    {
        return Err(
            "The --site filter does not match this deployment. Check the root and site selection."
                .to_owned(),
        );
    }
    Ok(())
}

/// Computes the canonical digest of `ContractBasis` for parity tests.
#[must_use]
pub fn contract_basis_digest(basis: &ContractBasis) -> ContentDigest {
    basis.basis_digest()
}

#[cfg(test)]
mod doctor_stale_writer_tests {
    use super::*;

    #[test]
    fn stale_writer_doctor_agent_response_sets_resnapshot_required_and_refresh_and_retry()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut report =
            fss_reference::doctor::inspect_deployment(std::path::Path::new("/nonexistent-rc-t55"));
        report.verdict = DoctorVerdict::Healthy;
        report.possibly_stale = true;
        let principal = PrincipalId::parse("principal:stale-check")?;
        let req_digest = ContentDigest::sha256(b"stale-writer-doctor-test");
        let rendered = doctor_agent_response(&report, &principal, req_digest, None, None)?;
        assert!(rendered.contains(r#""operationId":"AOP-014""#));
        assert!(rendered.contains(r#""resnapshotRequired":true"#));
        assert!(rendered.contains(r#""recoveryClass":"refresh_and_retry""#));
        assert!(rendered.contains(r#""effectiveCapabilities":[]"#));
        Ok(())
    }
}
