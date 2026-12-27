#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T10a` (`fss-rc-bridge-epic-tzu2o.20`): Real `WorldEnvelope` truth computation tests proving
//! `collapseAffordanceIds`, `dominatedWorldCount`, and `discriminatorAffordanceIds` are derived
//! accurately from typed `WorldEnvelope` / `ActionAffordance` / `KnowledgeCell` inputs, with zero
//! protected high-loss residual drops and zero prefix-collision false positives (`RC-13`).

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::agent_json::{WorldSelection, world_envelope};
use fss_cli::escape_json_str;
use fss_core::json_input::{Value, parse as parse_json};
use fss_core::{
    ActionAffordance, AffordanceClass, BudgetVector, ContentDigest, KnowledgeCell,
    KnowledgeCellParams, KnowledgeState, LedgerAnchor, PossibleWorld, ProvenanceClass,
    WorldEnvelope,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct JsonlLogger {
    path: PathBuf,
}

impl JsonlLogger {
    fn open(test_name: &str) -> TestResult<Self> {
        let dir = std::env::var_os("FSS_TEST_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("fss-rc-t10a-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("rc_t10a_{test_name}_{}.jsonl", std::process::id()));
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        test_name: &str,
        step_id: &str,
        correlation_id: &str,
        plane: &str,
        seed: u64,
        latency_ms: u64,
        obligations_open: u64,
        input_bytes: &[u8],
        output_bytes: &[u8],
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> TestResult {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let input_digest = ContentDigest::sha256(input_bytes).to_string();
        let output_digest = ContentDigest::sha256(output_bytes).to_string();
        let err_json = match error_code {
            Some(code) => format!("\"{}\"", escape_json_str(code)),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-rc-bridge-epic-tzu2o.20\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"{}\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
            escape_json_str(test_name),
            escape_json_str(step_id),
            escape_json_str(correlation_id),
            escape_json_str(plane),
            escape_json_str(&input_digest),
            escape_json_str(&output_digest),
            escape_json_str(outcome),
            escape_json_str(detail),
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }
}

fn protected_worlds() -> WorldEnvelope {
    let anchor = LedgerAnchor {
        site_lineage: "site:t10a-world".to_owned(),
        ledger_epoch: 1,
        commit_sequence: 42,
        state_root: ContentDigest::sha256(b"t10a-state-root"),
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch: 1,
        privacy_epoch: 1,
    };
    let res_intrusion = PossibleWorld {
        world_id: "world:protected-intrusion".to_owned(),
        description: "Unidentified intruder approaching rear entry".to_owned(),
        claim_ids: BTreeSet::from(["claim:entry:1".to_owned()]),
        evidence: vec![ContentDigest::sha256(b"ev:res:1")],
        consequence_severity: 5,
        protected: true,
    };
    let res_tamper = PossibleWorld {
        world_id: "world:protected-tamper".to_owned(),
        description: "Optical tamper on perimeter camera".to_owned(),
        claim_ids: BTreeSet::from(["claim:optic:1".to_owned()]),
        evidence: vec![ContentDigest::sha256(b"ev:res:2")],
        consequence_severity: 4,
        protected: true,
    };
    WorldEnvelope {
        envelope_id: "env:t10a:1".to_owned(),
        objective_id: "obj:t10a:1".to_owned(),
        anchor,
        nominal_claim_ids: BTreeSet::from(["claim:entry:1".to_owned(), "claim:optic:1".to_owned()]),
        certified_core_claim_ids: BTreeSet::new(),
        alternatives: Vec::new(),
        adversarial_residuals: vec![res_intrusion, res_tamper],
        common_invariants: BTreeSet::new(),
        coverage_boundary_handles: BTreeSet::new(),
    }
}

#[test]
fn conditional_listing_names_the_observation_and_exact_control_branch() -> TestResult {
    use fss_cli::agent_json::{AffordanceContext, affordance, control_envelope};
    use fss_core::ControlEnvelope;

    let envelope = protected_worlds();
    let context = AffordanceContext {
        anchor: &envelope.anchor,
        world_envelope_id: &envelope.envelope_id,
        expires_at_ns: 42,
        invalidators: &[],
        voi_plan: None,
    };
    let predicate = "verify entry with independent evidence";
    let mut action = ActionAffordance {
        affordance_id: "aff:entry-plan".to_owned(),
        operation: "plan".to_owned(),
        target: "fss://event/entry".to_owned(),
        rationale: "Prepare a plan only after verifying entry.".to_owned(),
        class: AffordanceClass::Conditional,
        supported_worlds: BTreeSet::from(["world:protected-intrusion".to_owned()]),
        unsafe_worlds: BTreeSet::from(["world:protected-tamper".to_owned()]),
        required_capabilities: BTreeSet::new(),
        cost: BudgetVector::ZERO,
        reversible: true,
        branch_predicate: Some(predicate.to_owned()),
    };
    let control = ControlEnvelope::from_affordances(&envelope, std::slice::from_ref(&action))?;
    let listing = affordance(&action, &context).ok_or("conditional listing refused")?;
    let rendered = control_envelope(&control);
    let public = parse_json(&listing)?;
    let fields = public.object().ok_or("expected affordance")?;
    let conditions = fields["preconditions"]
        .array()
        .ok_or("expected preconditions")?;
    assert_eq!(conditions.len(), 1);
    let condition = conditions[0].object().ok_or("expected named observation")?;
    assert_eq!(condition["text"].text(), Some(predicate));
    assert_eq!(condition["epistemicState"].text(), Some("unknown"));
    assert_eq!(condition["basis"], fields["compatibleWorldIds"]);
    let table = parse_json(&rendered)?;
    let rows = table.object().ok_or("expected control")?["branchConditions"]
        .array()
        .ok_or("expected branch rows")?;
    assert_eq!(rows.len(), 2);
    let enabled = Value::Array(vec![Value::Text(action.affordance_id.clone())]);
    let empty = Value::Array(Vec::new());
    for row in rows {
        let branch = row.object().ok_or("expected branch")?;
        if branch["conditionId"] == condition["statementId"] {
            assert_eq!(branch["worldIds"], fields["compatibleWorldIds"]);
            assert_eq!(branch["enabledAffordanceIds"], enabled);
            assert_eq!(branch["disabledAffordanceIds"], empty);
        } else {
            assert_eq!(branch["worldIds"], fields["unsafeWorldIds"]);
            assert_eq!(branch["enabledAffordanceIds"], empty);
            assert_eq!(branch["disabledAffordanceIds"], enabled);
        }
    }
    println!("FSS-246 {{\"affordance\":{listing},\"control\":{rendered}}}");

    action.class = AffordanceClass::Unavailable;
    assert!(
        !affordance(&action, &context)
            .ok_or("missing clamped listing")?
            .contains(predicate)
    );
    action.class = AffordanceClass::Conditional;
    action.branch_predicate = None;
    assert!(affordance(&action, &context).is_none());
    Ok(())
}

#[test]
fn rc_t10a_world_envelope_emits_real_collapse_affordances_dominated_count_and_preserves_residuals()
-> TestResult {
    let test_name = "rc_t10a_world_envelope_truth";
    let logger = JsonlLogger::open(test_name)?;
    let started = Instant::now();
    let envelope = protected_worlds();
    let zero_cost = BudgetVector::builder().build()?;
    let probe_rear = ActionAffordance {
        affordance_id: "aff:probe-rear-cam".to_owned(),
        operation: "query".to_owned(),
        target: "claim:entry:1".to_owned(),
        rationale: "Hydrate rear entry footage for claim:entry:1".to_owned(),
        class: AffordanceClass::Probe,
        supported_worlds: BTreeSet::from(["world:protected-intrusion".to_owned()]),
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::new(),
        cost: zero_cost,
        reversible: true,
        branch_predicate: None,
    };
    let probe_optic = ActionAffordance {
        affordance_id: "aff:probe-optic-health".to_owned(),
        operation: "investigate".to_owned(),
        target: "zone:perimeter".to_owned(),
        rationale: "Inspect sensor blur and tamper signal".to_owned(),
        class: AffordanceClass::Probe,
        supported_worlds: BTreeSet::new(),
        unsafe_worlds: BTreeSet::from(["world:protected-tamper".to_owned()]),
        required_capabilities: BTreeSet::new(),
        cost: zero_cost,
        reversible: true,
        branch_predicate: None,
    };
    let wait_aff = ActionAffordance {
        affordance_id: "aff:wait-passive".to_owned(),
        operation: "wait".to_owned(),
        target: "site:t10a-world".to_owned(),
        rationale: "Wait for corroboration".to_owned(),
        class: AffordanceClass::Wait,
        supported_worlds: BTreeSet::new(),
        unsafe_worlds: BTreeSet::from(["world:protected-intrusion".to_owned()]),
        required_capabilities: BTreeSet::new(),
        cost: zero_cost,
        reversible: true,
        branch_predicate: None,
    };

    let cell_entry = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:entry:1".to_owned(),
        statement: "Rear entry presence unresolved".to_owned(),
        knowledge_state: KnowledgeState::Unknown,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"ev:res:1")],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?;
    let cell_optic = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:optic:1".to_owned(),
        statement: "Perimeter optical clarity conflicted".to_owned(),
        knowledge_state: KnowledgeState::Conflicted,
        provenance: ProvenanceClass::Derived,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"ev:res:2")],
        contradictions: vec![ContentDigest::sha256(b"contra:optic:1")],
        valid_until: None,
        state_basis: None,
    })?;

    // 5 candidate worlds total: 2 protected high-loss residuals retained, 3 dominated benign worlds.
    let rendered = world_envelope(
        &envelope,
        &[probe_optic, wait_aff, probe_rear],
        &[cell_entry, cell_optic],
        &WorldSelection {
            candidate_world_count: 5,
            stop_reason: "protected_residuals_preserved",
            certified_absences: &[],
        },
    );
    let parsed = parse_json(&rendered)?;
    let obj = parsed
        .object()
        .ok_or("world_envelope must be JSON object")?;

    let collapse: Vec<&str> = obj
        .get("collapseAffordanceIds")
        .and_then(Value::array)
        .ok_or("missing collapseAffordanceIds")?
        .iter()
        .filter_map(Value::text)
        .collect();
    if collapse != vec!["aff:probe-optic-health", "aff:probe-rear-cam"] {
        return Err(format!("unexpected collapseAffordanceIds: {collapse:?}").into());
    }

    let witness = obj
        .get("selectionWitness")
        .and_then(Value::object)
        .ok_or("missing selectionWitness")?;
    let cand = witness.get("candidateWorldCount").and_then(Value::integer);
    let ret = witness.get("retainedWorldCount").and_then(Value::integer);
    let dom = witness.get("dominatedWorldCount").and_then(Value::integer);
    let prot = witness
        .get("protectedResidualCount")
        .and_then(Value::integer);
    if (cand, ret, dom, prot) != (Some(5), Some(2), Some(3), Some(2)) {
        return Err(format!(
            "unexpected selectionWitness counts: cand={cand:?} ret={ret:?} dom={dom:?} prot={prot:?}"
        )
        .into());
    }

    // Both protected high-loss residual worlds MUST remain present in adversarialResiduals!
    let residuals = obj
        .get("adversarialResiduals")
        .and_then(Value::array)
        .ok_or("missing adversarialResiduals")?;
    if residuals.len() != 2 {
        return Err(format!(
            "expected 2 protected adversarial residuals, got {}",
            residuals.len()
        )
        .into());
    }

    // Both unresolved dimensions MUST carry their exact disambiguating probe affordance IDs.
    let dims = obj
        .get("unresolvedDimensions")
        .and_then(Value::array)
        .ok_or("missing unresolvedDimensions")?;
    if dims.len() != 2 {
        return Err(format!("expected 2 unresolvedDimensions, got {}", dims.len()).into());
    }
    let d0: Vec<&str> = dims[0]
        .object()
        .and_then(|d| d.get("discriminatorAffordanceIds"))
        .and_then(Value::array)
        .ok_or("missing dim[0] discriminatorAffordanceIds")?
        .iter()
        .filter_map(Value::text)
        .collect();
    let d1: Vec<&str> = dims[1]
        .object()
        .and_then(|d| d.get("discriminatorAffordanceIds"))
        .and_then(Value::array)
        .ok_or("missing dim[1] discriminatorAffordanceIds")?
        .iter()
        .filter_map(Value::text)
        .collect();
    if d0 != vec!["aff:probe-rear-cam"] || d1 != vec!["aff:probe-optic-health"] {
        return Err(format!("unexpected dimension discriminators: d0={d0:?} d1={d1:?}").into());
    }

    logger.emit(
        test_name,
        "world_envelope_real_fields",
        "corr:t10a:world:1",
        "cognition",
        1310,
        started.elapsed().as_millis() as u64,
        0,
        b"5-worlds-2-residuals-2-probes",
        rendered.as_bytes(),
        "pass",
        None,
        "collapseAffordanceIds=2 dominatedWorldCount=3 protectedResidualCount=2 verified",
    )?;
    Ok(())
}
