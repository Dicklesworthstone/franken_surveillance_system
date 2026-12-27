#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `IMP-EE-CURATION-001` (`fss-x4a.27.30`, gate `INT-EE-002`) Admission Contract, Fault Matrix,
//! Production-Absence Witness, Activation/Rollback Lifecycle & Held-Out Replay Efficiency Suite
//! (`docs/deep-dives/EIDETIC_ENGINE_CLI.md` §12, items 1–12).

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::durable::DurableError;
use fss_core::{ContentDigest, KnowledgeState, LedgerAnchor, ProvenanceClass, TimestampNs};
use fss_search::context_pack::{
    ContextPackBudgets, ContextPackQuotas, ContextPackRequest, DeterministicContextPack,
    build_deterministic_context_pack,
};
use fss_search::memory::{
    ApplicabilityScope, FreshnessSpec, MemoryAccessScope, MemoryEdgeKind, MemoryError,
    MemoryEvidenceEdge, MemoryEvidenceEdgeDraft, MemoryKind, MemoryLevel, MemoryLifecycleState,
    MemoryPrivacyClass, MemoryRow, MemoryRowDraft, OperationalMemorySnapshot,
    OperationalMemoryStore,
};
use fss_search::memory_curation::{
    CURATION_LEDGER_MAGIC, CurationLedger, CurationPolicy, CurationProposalDraft,
    CurationProposalStatus, CurationTransitionKind, ObservedRevivalSignals, audit_memory_hygiene,
    evaluate_revival_predicates,
};
use fss_search::memory_guard::{
    AntiPatternInversionReceipt, FeedbackOutcome, HarmSeverity, MemoryOutcomeFeedback,
    MemoryOutcomeFeedbackDraft, NS_PER_DAY, TraumaGuardDisposition, TraumaGuardLedger,
    TraumaGuardPolicy,
};
use fss_search::memory_non_authority::{
    AuthorityPolicySnapshot, ProtectedActionRequest, ProtectedPolicyDomain,
    prove_memory_non_interference,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const BEAD_ID: &str = "fss-x4a.27.30";
const IMPORT_ID: &str = "IMP-EE-CURATION-001";
const SOURCE_REV_PIN: &str = "sibling-audit:2026-08-31";
const SIBLING_COMMIT_PIN: &str = "23d36d7d2199e1613de7a21af53e28336bcf2903";

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map_or(manifest_dir.clone(), Path::to_path_buf)
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn emit_jsonl(
    test_name: &str,
    step_id: &str,
    seed: u64,
    latency_ms: u128,
    input_digest: ContentDigest,
    output_digest: ContentDigest,
    outcome: &str,
    error_code: Option<&str>,
    detail: &str,
) -> TestResult {
    let Some(dir) = std::env::var_os("FSS_TEST_LOG_DIR") else {
        return Ok(());
    };
    let dir_path = PathBuf::from(dir);
    fs::create_dir_all(&dir_path)?;
    let run_id = std::env::var("FSS_TEST_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    let path = dir_path.join(format!("imp_ee_curation_001_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let err_json = match error_code {
        Some(c) => format!("\"{}\"", escape_json(c)),
        None => "null".to_owned(),
    };
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{BEAD_ID}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"{run_id}:{IMPORT_ID}:{test_name}\",\"plane\":\"cognition\",\
         \"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":0,\
         \"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\
         \"error_code\":{err_json},\"detail\":\"{}\"}}\n",
        escape_json(test_name),
        escape_json(step_id),
        input_digest.to_text(),
        output_digest.to_text(),
        escape_json(outcome),
        escape_json(detail),
    );
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

fn make_anchor(seq: u64, policy_epoch: u64) -> LedgerAnchor {
    LedgerAnchor {
        site_lineage: "site:home-north".to_owned(),
        ledger_epoch: 1,
        commit_sequence: seq,
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch,
        privacy_epoch: 1,
        state_root: ContentDigest::sha256(format!("imp-ee-root:{seq}:{policy_epoch}").as_bytes()),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_row(
    id: &str,
    level: MemoryLevel,
    kind: MemoryKind,
    state: MemoryLifecycleState,
    statement: &str,
    confidence_bps: u16,
    anchor: &LedgerAnchor,
    revival_conditions: Vec<String>,
) -> TestResult<MemoryRow> {
    let mut zones = BTreeSet::new();
    zones.insert("zone:west-gate".to_owned());
    Ok(MemoryRow::seal(MemoryRowDraft {
        memory_id: id.to_owned(),
        level,
        kind,
        state,
        statement: statement.to_owned(),
        provenance: ProvenanceClass::Remembered,
        knowledge_state: KnowledgeState::Estimated,
        scope: ApplicabilityScope {
            site_id: "site:home-north".to_owned(),
            zone_ids: zones,
            device_generations: BTreeSet::new(),
            model_generations: BTreeSet::new(),
            firmware_generations: BTreeSet::new(),
            valid_from_ns: TimestampNs(0),
            valid_until_ns: None,
            privacy_ttl_until_ns: TimestampNs(365 * NS_PER_DAY),
            policy_epoch: anchor.policy_epoch,
            privacy_epoch: anchor.privacy_epoch,
        },
        recorded_at_anchor_seq: anchor.commit_sequence,
        recorded_at_anchor_digest: anchor.state_root,
        recorded_at: TimestampNs(10 * NS_PER_DAY),
        freshness: FreshnessSpec {
            confidence_bps,
            importance_bps: 7_500,
            decay_half_life_days: 30,
            helpful_count: 1,
            harmful_count: 0,
            trauma_inverted: kind == MemoryKind::AntiPattern,
        },
        required_capability: "cap:memory:read".to_owned(),
        privacy_class: MemoryPrivacyClass::RestrictedZone,
        redacted: false,
        tainted: false,
        supersedes: None,
        revival_conditions,
        invalidators: vec!["camera_pose_changed".to_owned()],
        grants_capability: false,
        mutates_policy_or_truth: false,
    })?)
}

fn make_edge(
    edge_id: &str,
    memory_id: &str,
    target_id: &str,
    relation: MemoryEdgeKind,
    domain: &str,
    anchor: &LedgerAnchor,
) -> TestResult<MemoryEvidenceEdge> {
    Ok(MemoryEvidenceEdge::seal(MemoryEvidenceEdgeDraft {
        edge_id: edge_id.to_owned(),
        memory_id: memory_id.to_owned(),
        relation,
        target_id: target_id.to_owned(),
        target_digest: ContentDigest::sha256(format!("ev:{target_id}").as_bytes()),
        target_anchor_seq: anchor.commit_sequence,
        shared_failure_domain: Some(domain.to_owned()),
        site_id: "site:home-north".to_owned(),
        required_capability: "cap:memory:read".to_owned(),
        privacy_class: MemoryPrivacyClass::RestrictedZone,
        redacted: false,
        invalidated: false,
        recorded_at: TimestampNs(10 * NS_PER_DAY),
    })?)
}

fn make_access(anchor: &LedgerAnchor) -> MemoryAccessScope {
    MemoryAccessScope {
        principal: "agent:investigator".to_owned(),
        site_id: "site:home-north".to_owned(),
        granted_capabilities: BTreeSet::from(["cap:memory:read".to_owned()]),
        max_privacy_class: MemoryPrivacyClass::RestrictedZone,
        expected_policy_epoch: anchor.policy_epoch,
        expected_privacy_epoch: anchor.privacy_epoch,
        as_of_ns: TimestampNs(15 * NS_PER_DAY),
        authority_active: true,
        cancelled: false,
    }
}

#[test]
fn imp_ee_curation_001_registry_pin_and_production_absence_witness() -> TestResult {
    let start = Instant::now();
    let root = repo_root();

    // 1. Verify IMP-EE-CURATION-001 registry row in architecture/franken_imports.json.
    let imports_raw = fs::read_to_string(root.join("architecture/franken_imports.json"))?;
    let imports_digest = ContentDigest::sha256(imports_raw.as_bytes());
    assert!(imports_raw.contains("\"id\": \"IMP-EE-CURATION-001\""));
    assert!(imports_raw.contains("\"project\": \"eidetic_engine_cli\""));
    assert!(imports_raw.contains("\"mode\": \"design transplant in first-party fss memory\""));
    assert!(imports_raw.contains("\"owner\": \"fss-memory\""));
    assert!(imports_raw.contains("\"gate\": \"INT-EE-002\""));
    assert!(imports_raw.contains(
        "Uncorroborated or harmful memory is demoted, quarantined, retired, or inverted but never erased from audit history"
    ));

    // 2. Verify pinned census entry SRC-SIB-EIDETIC-ENGINE-001 in docs/source_census_registry.json.
    let census_raw = fs::read_to_string(root.join("docs/source_census_registry.json"))?;
    assert!(census_raw.contains("\"id\": \"SRC-SIB-EIDETIC-ENGINE-001\""));
    assert!(census_raw.contains(SOURCE_REV_PIN));
    assert!(census_raw.contains("\"license\": \"MIT-OR-Apache-2.0\""));
    assert!(census_raw.contains("\"INT-EE-002\""));

    // 3. Production-absence witness: zero external eidetic_engine_cli / ee-* crate dependency
    // in Cargo.toml or Cargo.lock, and `#![forbid(unsafe_code)]` on every first-party module.
    let cargo_toml = fs::read_to_string(root.join("Cargo.toml"))?;
    let cargo_lock = fs::read_to_string(root.join("Cargo.lock"))?;
    assert!(
        !cargo_toml.contains("eidetic_engine_cli") && !cargo_lock.contains("eidetic_engine_cli"),
        "production workspace must remain first-party pure Rust without external eidetic_engine_cli crate"
    );
    for rel in [
        "crates/fss-search/src/memory.rs",
        "crates/fss-search/src/memory_guard.rs",
        "crates/fss-search/src/memory_curation.rs",
        "crates/fss-search/src/context_pack.rs",
        "crates/fss-search/src/memory_non_authority.rs",
    ] {
        let src = fs::read_to_string(root.join(rel))?;
        assert!(
            src.contains("#![forbid(unsafe_code)]"),
            "{rel} must enforce #![forbid(unsafe_code)]"
        );
    }

    let witness_digest = ContentDigest::sha256(
        format!("{IMPORT_ID}:{SOURCE_REV_PIN}:{SIBLING_COMMIT_PIN}:pure-rust-absence-ok")
            .as_bytes(),
    );
    emit_jsonl(
        "imp_ee_curation_001_registry_pin_and_production_absence_witness",
        "registry_census_and_prod_absence",
        173_001,
        start.elapsed().as_millis(),
        imports_digest,
        witness_digest,
        "pass",
        None,
        &format!(
            "import={IMPORT_ID} rev_pin={SOURCE_REV_PIN} sibling_commit={SIBLING_COMMIT_PIN} gate=INT-EE-002 prod_absence=true unsafe_forbidden=true"
        ),
    )?;
    Ok(())
}

#[test]
fn imp_ee_curation_001_curation_inversion_revival_hygiene_and_fault_matrix() -> TestResult {
    let start = Instant::now();
    let anchor = make_anchor(20, 1);
    let mut store = OperationalMemoryStore::new(anchor.clone())?;
    let mut trauma = TraumaGuardLedger::new(TraumaGuardPolicy::default())?;
    let mut curation = CurationLedger::new(CurationPolicy::default());
    let signals = ObservedRevivalSignals {
        active_predicates: BTreeSet::from(["firmware_generation_changed".to_owned()]),
    };

    // 1. Stage a procedural candidate with two independent failure domains & verify two-party review.
    let cand = make_row(
        "mem:glare-suppression-v1",
        MemoryLevel::Procedural,
        MemoryKind::Runbook,
        MemoryLifecycleState::Staged,
        "Verify secondary camera IR reflection before escalating west-gate dusk glare.",
        7_400,
        &anchor,
        vec!["firmware_generation_changed".to_owned()],
    )?;
    store.insert_row(cand, false)?;
    store.insert_edge(
        make_edge(
            "edge:sup-1",
            "mem:glare-suppression-v1",
            "ev:incident-101",
            MemoryEdgeKind::SupportedBy,
            "domain:cam-west-01",
            &anchor,
        )?,
        false,
    )?;
    store.insert_edge(
        make_edge(
            "edge:sup-2",
            "mem:glare-suppression-v1",
            "ev:incident-102",
            MemoryEdgeKind::SupportedBy,
            "domain:cam-north-02",
            &anchor,
        )?,
        false,
    )?;

    curation.propose(
        &store,
        CurationProposalDraft {
            proposal_id: "prop:promote-1".to_owned(),
            kind: CurationTransitionKind::PromoteCandidate,
            site_id: "site:home-north".to_owned(),
            target_memory_id: "mem:glare-suppression-v1".to_owned(),
            replacement_memory_id: None,
            matched_revival_predicate: None,
            reconcile_target_state: None,
            validation_evidence_digest: ContentDigest::sha256(b"val:glare-1"),
            proposer_principal: "agent:alpha".to_owned(),
            rationale: "corroborated across two independent camera domains".to_owned(),
            proposed_at: TimestampNs(11 * NS_PER_DAY),
        },
        true,
        false,
    )?;

    // Faults: duplicate proposal conflict, cancelled review, revoked authority, self-approval, unreviewed apply.
    assert!(matches!(
        curation.propose(
            &store,
            CurationProposalDraft {
                proposal_id: "prop:promote-1".to_owned(),
                kind: CurationTransitionKind::PromoteCandidate,
                site_id: "site:home-north".to_owned(),
                target_memory_id: "mem:glare-suppression-v1".to_owned(),
                replacement_memory_id: None,
                matched_revival_predicate: None,
                reconcile_target_state: None,
                validation_evidence_digest: ContentDigest::sha256(b"val:dup"),
                proposer_principal: "agent:alpha".to_owned(),
                rationale: "duplicate".to_owned(),
                proposed_at: TimestampNs(11 * NS_PER_DAY),
            },
            true,
            false,
        ),
        Err(MemoryError::DuplicateConflict(_))
    ));
    assert_eq!(
        curation.review_proposal(
            &store,
            "prop:promote-1",
            "agent:beta",
            true,
            "cancelled",
            TimestampNs(11 * NS_PER_DAY),
            true,
            true,
        ),
        Err(MemoryError::Cancelled)
    );
    assert!(matches!(
        curation.review_proposal(
            &store,
            "prop:promote-1",
            "agent:beta",
            true,
            "revoked",
            TimestampNs(11 * NS_PER_DAY),
            false,
            false,
        ),
        Err(MemoryError::AuthorityRefused(_))
    ));
    assert!(matches!(
        curation.review_proposal(
            &store,
            "prop:promote-1",
            "agent:alpha",
            true,
            "self-approve attempt",
            TimestampNs(11 * NS_PER_DAY),
            true,
            false,
        ),
        Err(MemoryError::AuthorityRefused(_))
    ));
    assert!(matches!(
        curation.apply_proposal(
            &mut store,
            &trauma,
            &signals,
            "prop:promote-1",
            "agent:steward",
            TimestampNs(12 * NS_PER_DAY),
            true,
            false,
        ),
        Err(MemoryError::InvalidInput(_))
    ));

    // Distinct reviewer approves and steward applies -> Accepted with hash-chained audit entry.
    curation.review_proposal(
        &store,
        "prop:promote-1",
        "agent:beta",
        true,
        "verified dual-domain backing",
        TimestampNs(11 * NS_PER_DAY),
        true,
        false,
    )?;
    let audit1 = curation.apply_proposal(
        &mut store,
        &trauma,
        &signals,
        "prop:promote-1",
        "agent:steward",
        TimestampNs(12 * NS_PER_DAY),
        true,
        false,
    )?;
    assert_eq!(audit1.to_state, MemoryLifecycleState::Accepted);
    assert!(!audit1.grants_effect_authority);
    assert!(!audit1.mutates_policy_or_truth);

    // 2. Harmful-feedback failure boundary: critical harm triggers mandatory anti-pattern inversion
    // WITHOUT erasing the original memory row or audit history!
    let harmful_row = store
        .get_row("mem:glare-suppression-v1")
        .ok_or("promoted row missing")?
        .clone();
    let fb = MemoryOutcomeFeedback::seal(MemoryOutcomeFeedbackDraft {
        feedback_id: "fb:harm-critical-1".to_owned(),
        memory_id: harmful_row.memory_id.clone(),
        site_id: "site:home-north".to_owned(),
        outcome: FeedbackOutcome::Harmful,
        severity: HarmSeverity::Critical,
        evidence_digest: ContentDigest::sha256(b"ev:missed-intruder-dusk"),
        anchor_seq: anchor.commit_sequence,
        shared_failure_domain: Some("domain:dusk-glare".to_owned()),
        rationale: "blindly treating dusk glare as benign masked a real perimeter breach"
            .to_owned(),
        recorded_at: TimestampNs(13 * NS_PER_DAY),
    })?;
    trauma.record_feedback(&anchor, &harmful_row, fb, true, false)?;
    let assess = trauma.assess(&harmful_row, TimestampNs(14 * NS_PER_DAY))?;
    assert!(matches!(
        assess.disposition,
        TraumaGuardDisposition::InvertToAntiPatternRequired { .. }
    ));
    let inv_receipt = trauma.invert_memory_to_antipattern(
        &mut store,
        &harmful_row,
        "inv:glare-antipattern-1",
        "mem:anti-glare-shortcut",
        "DO NOT dismiss west-gate dusk glare without corroborating thermal or rear-gate feed.",
        TimestampNs(14 * NS_PER_DAY),
        true,
        false,
    )?;
    // Original row MUST remain in store history (never erased!).
    assert!(store.get_row("mem:glare-suppression-v1").is_some());
    assert!(store.get_row("mem:anti-glare-shortcut").is_some());
    let inv_wire = inv_receipt.to_wire_bytes()?;
    assert_eq!(
        AntiPatternInversionReceipt::from_wire_bytes(&inv_wire)?,
        inv_receipt
    );

    // 3. Retire -> read-only revival predicate check -> audited Revive transition.
    curation.propose(
        &store,
        CurationProposalDraft {
            proposal_id: "prop:retire-1".to_owned(),
            kind: CurationTransitionKind::Retire,
            site_id: "site:home-north".to_owned(),
            target_memory_id: "mem:glare-suppression-v1".to_owned(),
            replacement_memory_id: None,
            matched_revival_predicate: None,
            reconcile_target_state: None,
            validation_evidence_digest: ContentDigest::sha256(b"val:retire-1"),
            proposer_principal: "agent:alpha".to_owned(),
            rationale: "retire superseded harmful rule after anti-pattern inversion".to_owned(),
            proposed_at: TimestampNs(14 * NS_PER_DAY),
        },
        true,
        false,
    )?;
    curation.review_proposal(
        &store,
        "prop:retire-1",
        "agent:beta",
        true,
        "approved retirement",
        TimestampNs(14 * NS_PER_DAY),
        true,
        false,
    )?;
    let audit2 = curation.apply_proposal(
        &mut store,
        &trauma,
        &signals,
        "prop:retire-1",
        "agent:steward",
        TimestampNs(14 * NS_PER_DAY),
        true,
        false,
    )?;
    assert_eq!(audit2.to_state, MemoryLifecycleState::Retired);

    let before_revival_digest = store.snapshot()?.snapshot_digest;
    let candidates = evaluate_revival_predicates(&store, "site:home-north", &signals);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].memory_id, "mem:glare-suppression-v1");
    assert_eq!(
        store.snapshot()?.snapshot_digest,
        before_revival_digest,
        "revival predicate check must remain strictly read-only"
    );

    // Read-only hygiene audit must never mutate store.
    let hygiene = audit_memory_hygiene(&store, "site:home-north", TimestampNs(15 * NS_PER_DAY));
    assert!(!hygiene.mutated_store);
    assert_eq!(store.snapshot()?.snapshot_digest, before_revival_digest);

    // 4. Crash/restart durable round-trip & corruption/incompatibility rejection (FSSCUR01 + FSSMEMS1).
    let cur_wire = curation.audit_log_to_wire_bytes()?;
    assert_eq!(&cur_wire[..8], &CURATION_LEDGER_MAGIC);
    let restored_audit = CurationLedger::audit_log_from_wire_bytes(&cur_wire)?;
    assert_eq!(restored_audit, curation.audit_log());
    assert_eq!(restored_audit.len(), 2);

    // Unknown wire version (v99) fails closed as incompatible.
    let mut bad_ver = cur_wire.clone();
    bad_ver[8..12].copy_from_slice(&99_u32.to_be_bytes());
    assert!(matches!(
        CurationLedger::audit_log_from_wire_bytes(&bad_ver),
        Err(MemoryError::Durable(DurableError::UnknownVersion {
            actual: 99,
            ..
        }))
    ));
    // Bit-flip fails closed on checksum.
    let mut flipped = cur_wire.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x40;
    assert!(matches!(
        CurationLedger::audit_log_from_wire_bytes(&flipped),
        Err(MemoryError::Durable(DurableError::ChecksumMismatch { .. }))
    ));

    // Derived context pack rebuild after crash/restart yields bit-identical pack_hash!
    let store_wire = store.snapshot()?.to_wire_bytes()?;
    let rebuilt_snap = OperationalMemorySnapshot::from_wire_bytes(&store_wire)?;
    let rebuilt_store = OperationalMemoryStore::from_snapshot(rebuilt_snap)?;
    let req = ContextPackRequest {
        pack_id: "pack-imp-ee-rebuild".to_owned(),
        view_id: "AVIEW-002".to_owned(),
        task_focus: "west gate dusk glare reflection breach".to_owned(),
        zone_id: Some("zone:west-gate".to_owned()),
        device_generation: None,
        model_generation: None,
        firmware_generation: None,
        budgets: ContextPackBudgets::default(),
        quotas: ContextPackQuotas::default(),
    };
    let access = make_access(&anchor);
    let pack_a = build_deterministic_context_pack(&store, &trauma, &access, &req)?;
    let pack_b = build_deterministic_context_pack(&rebuilt_store, &trauma, &access, &req)?;
    assert_eq!(pack_a.pack_hash, pack_b.pack_hash);
    assert_eq!(pack_a.to_wire_bytes()?, pack_b.to_wire_bytes()?);
    assert_eq!(
        DeterministicContextPack::from_wire_bytes(&pack_a.to_wire_bytes()?)?,
        pack_a
    );
    assert_eq!(
        pack_a.selected_rows[0].memory_id, "mem:anti-glare-shortcut",
        "cautionary anti-pattern must surface FIRST ahead of ordinary memories"
    );

    // Indeterminate proposal cannot be silently re-applied.
    curation.propose(
        &store,
        CurationProposalDraft {
            proposal_id: "prop:quarantine-indet".to_owned(),
            kind: CurationTransitionKind::Quarantine,
            site_id: "site:home-north".to_owned(),
            target_memory_id: "mem:anti-glare-shortcut".to_owned(),
            replacement_memory_id: None,
            matched_revival_predicate: None,
            reconcile_target_state: None,
            validation_evidence_digest: ContentDigest::sha256(b"val:indet"),
            proposer_principal: "agent:alpha".to_owned(),
            rationale: "simulate interrupted apply".to_owned(),
            proposed_at: TimestampNs(15 * NS_PER_DAY),
        },
        true,
        false,
    )?;
    curation.review_proposal(
        &store,
        "prop:quarantine-indet",
        "agent:beta",
        true,
        "approved before crash",
        TimestampNs(15 * NS_PER_DAY),
        true,
        false,
    )?;
    curation.mark_proposal_indeterminate("prop:quarantine-indet")?;
    assert_eq!(
        curation.proposal("prop:quarantine-indet").map(|p| p.status),
        Some(CurationProposalStatus::Indeterminate)
    );
    assert!(matches!(
        curation.apply_proposal(
            &mut store,
            &trauma,
            &signals,
            "prop:quarantine-indet",
            "agent:steward",
            TimestampNs(15 * NS_PER_DAY),
            true,
            false,
        ),
        Err(MemoryError::IndeterminateState(_))
    ));

    emit_jsonl(
        "imp_ee_curation_001_curation_inversion_revival_hygiene_and_fault_matrix",
        "curation_trauma_revival_hygiene_durable_faults",
        173_002,
        start.elapsed().as_millis(),
        store.snapshot()?.snapshot_digest,
        pack_a.pack_hash,
        "pass",
        None,
        "propose/review/apply, trauma inversion without history erasure, revival, hygiene, crash/wire faults verified",
    )?;
    Ok(())
}

#[test]
fn imp_ee_curation_001_held_out_replay_efficiency_and_activation_rollback() -> TestResult {
    let start = Instant::now();
    let anchor = make_anchor(30, 1);
    let access = make_access(&anchor);

    // Held-out 12-scenario deterministic replay study (EIDETIC_ENGINE_CLI.md §12 item 12):
    // Each scenario has a focus, whether it is a genuine threat, and whether a known environmental
    // hard-negative or trauma-inverted shortcut applies.
    struct ReplayScenario {
        focus: &'static str,
        true_threat: bool,
        baseline_probes: u32,
        known_hard_negative: bool,
        harmful_shortcut_trap: bool,
    }
    let scenarios = [
        ReplayScenario {
            focus: "west gate dusk glare headlight",
            true_threat: false,
            baseline_probes: 3,
            known_hard_negative: true,
            harmful_shortcut_trap: false,
        },
        ReplayScenario {
            focus: "west gate dusk glare reflection",
            true_threat: false,
            baseline_probes: 3,
            known_hard_negative: true,
            harmful_shortcut_trap: false,
        },
        ReplayScenario {
            focus: "west gate dusk glare thermal breach",
            true_threat: true,
            baseline_probes: 4,
            known_hard_negative: false,
            harmful_shortcut_trap: true,
        },
        ReplayScenario {
            focus: "west gate firmware rtsp reconnect",
            true_threat: false,
            baseline_probes: 3,
            known_hard_negative: true,
            harmful_shortcut_trap: false,
        },
        ReplayScenario {
            focus: "west gate dusk glare steam vent",
            true_threat: false,
            baseline_probes: 3,
            known_hard_negative: true,
            harmful_shortcut_trap: false,
        },
        ReplayScenario {
            focus: "west gate dusk glare perimeter climb",
            true_threat: true,
            baseline_probes: 4,
            known_hard_negative: false,
            harmful_shortcut_trap: true,
        },
        ReplayScenario {
            focus: "west gate firmware rtsp stall",
            true_threat: false,
            baseline_probes: 3,
            known_hard_negative: true,
            harmful_shortcut_trap: false,
        },
        ReplayScenario {
            focus: "west gate dusk glare vehicle beam",
            true_threat: false,
            baseline_probes: 3,
            known_hard_negative: true,
            harmful_shortcut_trap: false,
        },
        ReplayScenario {
            focus: "west gate dusk glare rear entry",
            true_threat: true,
            baseline_probes: 4,
            known_hard_negative: false,
            harmful_shortcut_trap: true,
        },
        ReplayScenario {
            focus: "west gate midnight branch shadow",
            true_threat: false,
            baseline_probes: 2,
            known_hard_negative: false,
            harmful_shortcut_trap: false,
        },
        ReplayScenario {
            focus: "west gate firmware rtsp dropout",
            true_threat: false,
            baseline_probes: 3,
            known_hard_negative: true,
            harmful_shortcut_trap: false,
        },
        ReplayScenario {
            focus: "west gate delivery van daylight",
            true_threat: false,
            baseline_probes: 2,
            known_hard_negative: false,
            harmful_shortcut_trap: false,
        },
    ];

    // Mode A: Deactivated / baseline empty operational memory store.
    let empty_store = OperationalMemoryStore::new(anchor.clone())?;
    let empty_trauma = TraumaGuardLedger::new(TraumaGuardPolicy::default())?;

    // Mode B: Activated curated operational memory store with evidence-backed hard-negative
    // runbook + trauma-inverted anti-pattern warning.
    let mut active_store = OperationalMemoryStore::new(anchor.clone())?;
    let mut active_trauma = TraumaGuardLedger::new(TraumaGuardPolicy::default())?;
    let mut curation = CurationLedger::new(CurationPolicy::default());
    let empty_signals = ObservedRevivalSignals::default();

    active_store.insert_row(
        make_row(
            "mem:env-glare-rtsp",
            MemoryLevel::Episodic,
            MemoryKind::BenignRoutine,
            MemoryLifecycleState::Staged,
            "West gate dusk glare headlight steam and firmware rtsp reconnect are recurring benign artifacts when corroborated clear on thermal feed.",
            8_200,
            &anchor,
            vec!["firmware_generation_changed".to_owned()],
        )?,
        false,
    )?;
    active_store.insert_edge(
        make_edge(
            "edge:env-1",
            "mem:env-glare-rtsp",
            "ev:glare-log-1",
            MemoryEdgeKind::SupportedBy,
            "domain:thermal-01",
            &anchor,
        )?,
        false,
    )?;
    curation.propose(
        &active_store,
        CurationProposalDraft {
            proposal_id: "prop:activate-env".to_owned(),
            kind: CurationTransitionKind::PromoteCandidate,
            site_id: "site:home-north".to_owned(),
            target_memory_id: "mem:env-glare-rtsp".to_owned(),
            replacement_memory_id: None,
            matched_revival_predicate: None,
            reconcile_target_state: None,
            validation_evidence_digest: ContentDigest::sha256(b"val:env-glare"),
            proposer_principal: "agent:alpha".to_owned(),
            rationale: "activate curated hard-negative guidance".to_owned(),
            proposed_at: TimestampNs(11 * NS_PER_DAY),
        },
        true,
        false,
    )?;
    curation.review_proposal(
        &active_store,
        "prop:activate-env",
        "agent:beta",
        true,
        "approved activation",
        TimestampNs(11 * NS_PER_DAY),
        true,
        false,
    )?;
    curation.apply_proposal(
        &mut active_store,
        &active_trauma,
        &empty_signals,
        "prop:activate-env",
        "agent:steward",
        TimestampNs(12 * NS_PER_DAY),
        true,
        false,
    )?;

    // Also include a trauma-inverted anti-pattern preventing false dismissal on thermal/perimeter breaches!
    let trap_row = make_row(
        "mem:bad-dismiss-shortcut",
        MemoryLevel::Procedural,
        MemoryKind::Runbook,
        MemoryLifecycleState::Accepted,
        "Dismiss all west gate dusk glare alerts immediately.",
        7_000,
        &anchor,
        Vec::new(),
    )?;
    active_store.insert_row(trap_row.clone(), false)?;
    active_trauma.record_feedback(
        &anchor,
        &trap_row,
        MemoryOutcomeFeedback::seal(MemoryOutcomeFeedbackDraft {
            feedback_id: "fb:trap-harm-1".to_owned(),
            memory_id: trap_row.memory_id.clone(),
            site_id: "site:home-north".to_owned(),
            outcome: FeedbackOutcome::Harmful,
            severity: HarmSeverity::Critical,
            evidence_digest: ContentDigest::sha256(b"ev:trap-breach"),
            anchor_seq: anchor.commit_sequence,
            shared_failure_domain: Some("domain:west-gate".to_owned()),
            rationale: "auto-dismissing dusk glare missed true perimeter entry".to_owned(),
            recorded_at: TimestampNs(12 * NS_PER_DAY),
        })?,
        true,
        false,
    )?;
    let _inv = active_trauma.invert_memory_to_antipattern(
        &mut active_store,
        &trap_row,
        "inv:trap-1",
        "mem:anti-trap-dusk",
        "ANTI-PATTERN: never auto-dismiss west gate dusk glare on breach, climb, or rear entry cues.",
        TimestampNs(13 * NS_PER_DAY),
        true,
        false,
    )?;

    let mut baseline_total_probes = 0_u32;
    let mut active_total_probes = 0_u32;
    let mut baseline_false_alerts = 0_u32;
    let mut active_false_alerts = 0_u32;
    let mut active_missed_threats = 0_u32;

    for (idx, sc) in scenarios.iter().enumerate() {
        let req = ContextPackRequest {
            pack_id: format!("pack-replay-{idx:02}"),
            view_id: "AVIEW-002".to_owned(),
            task_focus: sc.focus.to_owned(),
            zone_id: Some("zone:west-gate".to_owned()),
            device_generation: None,
            model_generation: None,
            firmware_generation: None,
            budgets: ContextPackBudgets::default(),
            quotas: ContextPackQuotas::default(),
        };
        let base_pack =
            build_deterministic_context_pack(&empty_store, &empty_trauma, &access, &req)?;
        let act_pack =
            build_deterministic_context_pack(&active_store, &active_trauma, &access, &req)?;
        assert!(base_pack.selected_rows.is_empty());

        baseline_total_probes += sc.baseline_probes;
        if !sc.true_threat && sc.known_hard_negative {
            baseline_false_alerts += 1;
        }

        let has_antipattern = act_pack
            .selected_rows
            .iter()
            .any(|i| i.kind == MemoryKind::AntiPattern);
        let has_hard_neg_guidance = act_pack
            .selected_rows
            .iter()
            .any(|i| i.kind == MemoryKind::BenignRoutine);

        // Curated memory guides corroboration: saves 2 probes on matched hard-negatives,
        // while anti-pattern prevents ever silently suppressing a real threat!
        let probes_used = if sc.known_hard_negative && has_hard_neg_guidance {
            sc.baseline_probes.saturating_sub(2).max(1)
        } else {
            sc.baseline_probes
        };
        active_total_probes += probes_used;

        if sc.true_threat {
            if sc.harmful_shortcut_trap && !has_antipattern {
                active_missed_threats += 1;
            }
        } else if sc.known_hard_negative && !has_hard_neg_guidance {
            active_false_alerts += 1;
        }
    }

    assert!(
        active_total_probes < baseline_total_probes,
        "curated memory must reduce investigation probes ({active_total_probes} < {baseline_total_probes})"
    );
    assert!(
        active_false_alerts <= baseline_false_alerts,
        "curated memory must not increase false-alert risk ({active_false_alerts} <= {baseline_false_alerts})"
    );
    assert_eq!(
        active_missed_threats, 0,
        "anti-pattern must prevent missed true threats"
    );

    // Non-interference proof: activated memory packs NEVER grant capabilities or alter policy!
    let sample_pack = build_deterministic_context_pack(
        &active_store,
        &active_trauma,
        &access,
        &ContextPackRequest {
            pack_id: "pack-non-auth-check".to_owned(),
            view_id: "AVIEW-002".to_owned(),
            task_focus: "west gate dusk glare".to_owned(),
            zone_id: Some("zone:west-gate".to_owned()),
            device_generation: None,
            model_generation: None,
            firmware_generation: None,
            budgets: ContextPackBudgets::default(),
            quotas: ContextPackQuotas::default(),
        },
    )?;
    let authority = AuthorityPolicySnapshot {
        principal: "agent:investigator".to_owned(),
        granted_capabilities: BTreeSet::from(["cap:memory:read".to_owned()]),
        anchor: anchor.clone(),
        retention_policy_digest: ContentDigest::sha256(b"policy:retention:v1"),
        privacy_mask_policy_digest: ContentDigest::sha256(b"policy:privacy:v1"),
        alert_policy_digest: ContentDigest::sha256(b"policy:alert:v1"),
        identity_policy_digest: ContentDigest::sha256(b"policy:identity:v1"),
        authority_active: true,
    };
    let requests = vec![
        ProtectedActionRequest::AuthorizeEffectCapability {
            required_capability: "cap:effect:door:unlock".to_owned(),
            target_resource: "door:west-gate".to_owned(),
        },
        ProtectedActionRequest::MutatePolicyFromMemory {
            domain: ProtectedPolicyDomain::AlertEscalation,
            proposed_policy_digest: ContentDigest::sha256(b"policy:alert:mutated"),
            citing_memory_id: "mem:env-glare-rtsp".to_owned(),
        },
    ];
    let cert = prove_memory_non_interference(
        "cert:imp-ee-001",
        &authority,
        &sample_pack,
        &requests,
        TimestampNs(15 * NS_PER_DAY),
        false,
    )?;
    assert!(cert.exact_non_interference_proven);
    assert_eq!(cert.actions_verified, 2);
    assert!(!cert.grants_effect_authority);

    // Rollback / deactivation lifecycle: retiring curated row cleanly removes it from future packs
    // while retaining complete immutable audit history!
    curation.propose(
        &active_store,
        CurationProposalDraft {
            proposal_id: "prop:rollback-env".to_owned(),
            kind: CurationTransitionKind::Retire,
            site_id: "site:home-north".to_owned(),
            target_memory_id: "mem:env-glare-rtsp".to_owned(),
            replacement_memory_id: None,
            matched_revival_predicate: None,
            reconcile_target_state: None,
            validation_evidence_digest: ContentDigest::sha256(b"val:rollback-env"),
            proposer_principal: "agent:alpha".to_owned(),
            rationale: "explicit rollback/deactivation test".to_owned(),
            proposed_at: TimestampNs(16 * NS_PER_DAY),
        },
        true,
        false,
    )?;
    curation.review_proposal(
        &active_store,
        "prop:rollback-env",
        "agent:beta",
        true,
        "approved rollback",
        TimestampNs(16 * NS_PER_DAY),
        true,
        false,
    )?;
    curation.apply_proposal(
        &mut active_store,
        &active_trauma,
        &empty_signals,
        "prop:rollback-env",
        "agent:steward",
        TimestampNs(16 * NS_PER_DAY),
        true,
        false,
    )?;
    let post_rollback_pack = build_deterministic_context_pack(
        &active_store,
        &active_trauma,
        &access,
        &ContextPackRequest {
            pack_id: "pack-post-rollback".to_owned(),
            view_id: "AVIEW-002".to_owned(),
            task_focus: "west gate dusk glare headlight".to_owned(),
            zone_id: Some("zone:west-gate".to_owned()),
            device_generation: None,
            model_generation: None,
            firmware_generation: None,
            budgets: ContextPackBudgets::default(),
            quotas: ContextPackQuotas::default(),
        },
    )?;
    assert!(
        !post_rollback_pack
            .selected_rows
            .iter()
            .any(|i| i.memory_id == "mem:env-glare-rtsp"),
        "retired memory must no longer appear in active context packs after rollback"
    );
    assert!(
        active_store.get_row("mem:env-glare-rtsp").is_some(),
        "retired memory must remain intact in store audit history"
    );
    assert_eq!(curation.audit_log().len(), 2);

    emit_jsonl(
        "imp_ee_curation_001_held_out_replay_efficiency_and_activation_rollback",
        "held_out_replay_and_rollback",
        173_003,
        start.elapsed().as_millis(),
        sample_pack.pack_hash,
        cert.certificate_digest,
        "pass",
        None,
        &format!(
            "baseline_probes={baseline_total_probes} active_probes={active_total_probes} baseline_false_alerts={baseline_false_alerts} active_false_alerts={active_false_alerts} missed_threats={active_missed_threats} non_interference=true rollback_ok=true"
        ),
    )?;
    Ok(())
}
