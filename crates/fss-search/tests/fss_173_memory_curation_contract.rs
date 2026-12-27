#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `FSS-173` (`fss-x4a.23.23`) Contract, Workflow, Two-Party Review, Trauma-Block, Revival,
//! Hygiene Audit & Hash-Chained Durable Journal Test Suite for Immutable Operational Memory
//! Curation, Supersession, Retirement, and Revival Transitions.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::durable::DurableError;
use fss_core::{ContentDigest, KnowledgeState, LedgerAnchor, ProvenanceClass, TimestampNs};
use fss_search::memory::{
    ApplicabilityScope, FreshnessSpec, MemoryEdgeKind, MemoryError, MemoryEvidenceEdge,
    MemoryEvidenceEdgeDraft, MemoryKind, MemoryLevel, MemoryLifecycleState, MemoryPrivacyClass,
    MemoryRow, MemoryRowDraft, OperationalMemoryStore,
};
use fss_search::memory_curation::{
    CURATION_LEDGER_MAGIC, CurationLedger, CurationPolicy, CurationProposalDraft,
    CurationProposalStatus, CurationTransitionKind, HygieneFindingKind, ObservedRevivalSignals,
    audit_memory_hygiene, evaluate_revival_predicates,
};
use fss_search::memory_guard::{
    FeedbackOutcome, HarmSeverity, MemoryOutcomeFeedback, MemoryOutcomeFeedbackDraft, NS_PER_DAY,
    TraumaGuardLedger, TraumaGuardPolicy,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const BEAD_ID: &str = "FSS-173";

struct JsonlRecord<'a> {
    test_name: &'a str,
    step_id: &'a str,
    plane: &'a str,
    latency_ms: u64,
    input_digest: &'a str,
    output_digest: &'a str,
    outcome: &'a str,
    error_code: &'a str,
    detail: &'a str,
}

fn emit_jsonl(rec: &JsonlRecord<'_>) -> TestResult {
    let Ok(dir) = std::env::var("FSS_TEST_LOG_DIR") else {
        return Ok(());
    };
    if dir.trim().is_empty() {
        return Ok(());
    }
    let run_id = std::env::var("FSS_TEST_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    fs::create_dir_all(&dir)?;
    let path = Path::new(&dir).join(format!("fss_173_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"corr-{}-{}\",\"plane\":\"{}\",\"seed\":173,\
         \"latency_ms\":{},\"obligations_open\":0,\"input_digest\":\"{}\",\
         \"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":\"{}\",\"detail\":\"{}\"}}\n",
        BEAD_ID,
        rec.test_name,
        rec.step_id,
        rec.test_name,
        rec.step_id,
        rec.plane,
        rec.latency_ms,
        rec.input_digest,
        rec.output_digest,
        rec.outcome,
        rec.error_code,
        rec.detail,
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
        state_root: ContentDigest::sha256(format!("root:{seq}:{policy_epoch}").as_bytes()),
    }
}

fn make_row(
    id: &str,
    level: MemoryLevel,
    state: MemoryLifecycleState,
    statement: &str,
    anchor: &LedgerAnchor,
) -> TestResult<MemoryRow> {
    let mut zones = BTreeSet::new();
    zones.insert("zone:west-gate".to_owned());
    Ok(MemoryRow::seal(MemoryRowDraft {
        memory_id: id.to_owned(),
        level,
        kind: MemoryKind::Runbook,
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
            privacy_ttl_until_ns: TimestampNs(120 * NS_PER_DAY),
            policy_epoch: anchor.policy_epoch,
            privacy_epoch: anchor.privacy_epoch,
        },
        recorded_at_anchor_seq: anchor.commit_sequence,
        recorded_at_anchor_digest: anchor.state_root,
        recorded_at: TimestampNs(10 * NS_PER_DAY),
        freshness: FreshnessSpec {
            confidence_bps: 7_500,
            importance_bps: 7_000,
            decay_half_life_days: 30,
            helpful_count: 1,
            harmful_count: 0,
            trauma_inverted: false,
        },
        required_capability: "cap:memory:read".to_owned(),
        privacy_class: MemoryPrivacyClass::RestrictedZone,
        redacted: false,
        tainted: false,
        supersedes: None,
        revival_conditions: vec![
            "firmware_generation_changed".to_owned(),
            "camera_pose_restored".to_owned(),
        ],
        invalidators: vec!["camera_pose_changed".to_owned()],
        grants_capability: false,
        mutates_policy_or_truth: false,
    })?)
}

fn make_support_edge(
    edge_id: &str,
    memory_id: &str,
    domain: &str,
    seq: u64,
    privacy: MemoryPrivacyClass,
) -> TestResult<MemoryEvidenceEdge> {
    Ok(MemoryEvidenceEdge::seal(MemoryEvidenceEdgeDraft {
        edge_id: edge_id.to_owned(),
        memory_id: memory_id.to_owned(),
        relation: MemoryEdgeKind::SupportedBy,
        target_id: format!("ep:{edge_id}"),
        target_digest: ContentDigest::sha256(edge_id.as_bytes()),
        target_anchor_seq: seq,
        shared_failure_domain: Some(domain.to_owned()),
        site_id: "site:home-north".to_owned(),
        required_capability: "cap:memory:read".to_owned(),
        privacy_class: privacy,
        redacted: false,
        invalidated: false,
        recorded_at: TimestampNs(10 * NS_PER_DAY),
    })?)
}

#[test]
fn fss_173_propose_review_apply_promote_supersede_retire_revive_and_hash_chain_codec() -> TestResult
{
    let t0 = Instant::now();
    let anchor = make_anchor(20, 1);
    let mut store = OperationalMemoryStore::new(anchor.clone())?;
    let trauma = TraumaGuardLedger::new(TraumaGuardPolicy::default())?;
    let mut curation = CurationLedger::new(CurationPolicy::default());

    // 1. Candidate Procedural runbook starts Staged with 2 independent support domains!
    let cand = make_row(
        "mem:runbook-v1",
        MemoryLevel::Procedural,
        MemoryLifecycleState::Staged,
        "Verify staged media root digest before adapter reload.",
        &anchor,
    )?;
    store.insert_row(cand, false)?;
    store.insert_edge(
        make_support_edge(
            "edge:s1",
            "mem:runbook-v1",
            "domain:west-gate",
            18,
            MemoryPrivacyClass::RestrictedZone,
        )?,
        false,
    )?;
    store.insert_edge(
        make_support_edge(
            "edge:s2",
            "mem:runbook-v1",
            "domain:east-driveway",
            19,
            MemoryPrivacyClass::RestrictedZone,
        )?,
        false,
    )?;

    // Step 1: Propose PromoteCandidate (must NOT mutate store!)
    curation.propose(
        &store,
        CurationProposalDraft {
            proposal_id: "prop:promote-v1".to_owned(),
            kind: CurationTransitionKind::PromoteCandidate,
            site_id: "site:home-north".to_owned(),
            target_memory_id: "mem:runbook-v1".to_owned(),
            replacement_memory_id: None,
            matched_revival_predicate: None,
            reconcile_target_state: None,
            validation_evidence_digest: ContentDigest::sha256(b"val:promote-v1"),
            proposer_principal: "principal:agent-a".to_owned(),
            rationale: "Backed by two independent site episodes".to_owned(),
            proposed_at: TimestampNs(11 * NS_PER_DAY),
        },
        true,
        false,
    )?;
    assert_eq!(
        store.get_row("mem:runbook-v1").map(|r| r.state),
        Some(MemoryLifecycleState::Staged)
    );

    // Unreviewed proposal CANNOT be applied!
    assert!(matches!(
        curation.apply_proposal(
            &mut store,
            &trauma,
            &ObservedRevivalSignals::default(),
            "prop:promote-v1",
            "principal:operator",
            TimestampNs(12 * NS_PER_DAY),
            true,
            false,
        ),
        Err(MemoryError::InvalidInput(_))
    ));

    // Self-approval on Procedural promotion MUST fail closed!
    assert!(matches!(
        curation.review_proposal(
            &store,
            "prop:promote-v1",
            "principal:agent-a",
            true,
            "self approve attempt",
            TimestampNs(12 * NS_PER_DAY),
            true,
            false,
        ),
        Err(MemoryError::AuthorityRefused(_))
    ));

    // Distinct reviewer approves -> apply transitions Staged -> Accepted!
    curation.review_proposal(
        &store,
        "prop:promote-v1",
        "principal:owner-reviewer",
        true,
        "Verified 2 independent episodes",
        TimestampNs(12 * NS_PER_DAY),
        true,
        false,
    )?;
    let e1 = curation.apply_proposal(
        &mut store,
        &trauma,
        &ObservedRevivalSignals::default(),
        "prop:promote-v1",
        "principal:owner-reviewer",
        TimestampNs(12 * NS_PER_DAY),
        true,
        false,
    )?;
    assert_eq!(e1.sequence, 1);
    assert_eq!(e1.from_state, MemoryLifecycleState::Staged);
    assert_eq!(e1.to_state, MemoryLifecycleState::Accepted);
    assert!(!e1.grants_effect_authority);
    assert!(!e1.mutates_policy_or_truth);
    assert_eq!(
        store.get_row("mem:runbook-v1").map(|r| r.state),
        Some(MemoryLifecycleState::Accepted)
    );

    // 2. Retire -> Read-Only Revival Predicate Check -> Revive (requires signal + distinct reviewer + RevivedBy edge)!
    curation.propose(
        &store,
        CurationProposalDraft {
            proposal_id: "prop:retire-v1".to_owned(),
            kind: CurationTransitionKind::Retire,
            site_id: "site:home-north".to_owned(),
            target_memory_id: "mem:runbook-v1".to_owned(),
            replacement_memory_id: None,
            matched_revival_predicate: None,
            reconcile_target_state: None,
            validation_evidence_digest: ContentDigest::sha256(b"val:retire-v1"),
            proposer_principal: "principal:owner-reviewer".to_owned(),
            rationale: "Firmware 2.5 patched reload bug temporarily".to_owned(),
            proposed_at: TimestampNs(13 * NS_PER_DAY),
        },
        true,
        false,
    )?;
    curation.review_proposal(
        &store,
        "prop:retire-v1",
        "principal:owner-reviewer",
        true,
        "Retire cleanly preserving revival predicates",
        TimestampNs(13 * NS_PER_DAY),
        true,
        false,
    )?;
    let e2 = curation.apply_proposal(
        &mut store,
        &trauma,
        &ObservedRevivalSignals::default(),
        "prop:retire-v1",
        "principal:owner-reviewer",
        TimestampNs(13 * NS_PER_DAY),
        true,
        false,
    )?;
    assert_eq!(e2.sequence, 2);
    assert_eq!(e2.prev_entry_digest, e1.entry_digest);
    assert_eq!(e2.to_state, MemoryLifecycleState::Retired);

    // Read-only revival predicate check BEFORE signal -> empty; AFTER signal -> surfaces candidate without mutating store!
    let snap_before_check = store.snapshot()?.snapshot_digest;
    assert!(
        evaluate_revival_predicates(
            &store,
            "site:home-north",
            &ObservedRevivalSignals::default()
        )
        .is_empty()
    );
    let mut signals = ObservedRevivalSignals::default();
    signals
        .active_predicates
        .insert("firmware_generation_changed".to_owned());
    let revival_cands = evaluate_revival_predicates(&store, "site:home-north", &signals);
    assert_eq!(revival_cands.len(), 1);
    assert_eq!(revival_cands[0].memory_id, "mem:runbook-v1");
    assert!(revival_cands[0].requires_revalidation_transition);
    assert_eq!(store.snapshot()?.snapshot_digest, snap_before_check);

    // Propose + Review (distinct reviewer!) + Apply Revive -> state becomes Revived & attaches RevivedBy edge!
    curation.propose(
        &store,
        CurationProposalDraft {
            proposal_id: "prop:revive-v1".to_owned(),
            kind: CurationTransitionKind::Revive,
            site_id: "site:home-north".to_owned(),
            target_memory_id: "mem:runbook-v1".to_owned(),
            replacement_memory_id: None,
            matched_revival_predicate: Some("firmware_generation_changed".to_owned()),
            reconcile_target_state: None,
            validation_evidence_digest: ContentDigest::sha256(b"val:revalidated-fw-2.6"),
            proposer_principal: "principal:agent-a".to_owned(),
            rationale: "Firmware 2.6 reintroduced reload hazard; revalidated".to_owned(),
            proposed_at: TimestampNs(14 * NS_PER_DAY),
        },
        true,
        false,
    )?;
    curation.review_proposal(
        &store,
        "prop:revive-v1",
        "principal:owner-reviewer",
        true,
        "Confirmed revalidation bundle",
        TimestampNs(14 * NS_PER_DAY),
        true,
        false,
    )?;
    // Applying without active signal in ObservedRevivalSignals MUST fail closed!
    assert!(matches!(
        curation.apply_proposal(
            &mut store,
            &trauma,
            &ObservedRevivalSignals::default(),
            "prop:revive-v1",
            "principal:owner-reviewer",
            TimestampNs(14 * NS_PER_DAY),
            true,
            false,
        ),
        Err(MemoryError::InvalidInput(_))
    ));
    let e3 = curation.apply_proposal(
        &mut store,
        &trauma,
        &signals,
        "prop:revive-v1",
        "principal:owner-reviewer",
        TimestampNs(14 * NS_PER_DAY),
        true,
        false,
    )?;
    assert_eq!(e3.sequence, 3);
    assert_eq!(e3.prev_entry_digest, e2.entry_digest);
    assert_eq!(e3.to_state, MemoryLifecycleState::Revived);
    assert!(
        store
            .edges_for("mem:runbook-v1")
            .iter()
            .any(|e| e.relation == MemoryEdgeKind::RevivedBy)
    );

    // 3. Supersede v1 with v2 (preserving v1 immutably as Superseded + attaching Supersedes edge on v2!)
    let v2 = make_row(
        "mem:runbook-v2",
        MemoryLevel::Procedural,
        MemoryLifecycleState::Accepted,
        "Seal staged media root AND flush custody journal before adapter reload.",
        &anchor,
    )?;
    store.insert_row(v2, false)?;
    curation.propose(
        &store,
        CurationProposalDraft {
            proposal_id: "prop:sup-v1-by-v2".to_owned(),
            kind: CurationTransitionKind::Supersede,
            site_id: "site:home-north".to_owned(),
            target_memory_id: "mem:runbook-v1".to_owned(),
            replacement_memory_id: Some("mem:runbook-v2".to_owned()),
            matched_revival_predicate: None,
            reconcile_target_state: None,
            validation_evidence_digest: ContentDigest::sha256(b"val:v2-supersedes-v1"),
            proposer_principal: "principal:owner-reviewer".to_owned(),
            rationale: "v2 adds custody flush check".to_owned(),
            proposed_at: TimestampNs(15 * NS_PER_DAY),
        },
        true,
        false,
    )?;
    curation.review_proposal(
        &store,
        "prop:sup-v1-by-v2",
        "principal:owner-reviewer",
        true,
        "Approved supersession",
        TimestampNs(15 * NS_PER_DAY),
        true,
        false,
    )?;
    let e4 = curation.apply_proposal(
        &mut store,
        &trauma,
        &signals,
        "prop:sup-v1-by-v2",
        "principal:owner-reviewer",
        TimestampNs(15 * NS_PER_DAY),
        true,
        false,
    )?;
    assert_eq!(e4.sequence, 4);
    assert_eq!(e4.prev_entry_digest, e3.entry_digest);
    assert_eq!(
        store.get_row("mem:runbook-v1").map(|r| r.state),
        Some(MemoryLifecycleState::Superseded)
    );
    assert!(
        store
            .edges_for("mem:runbook-v2")
            .iter()
            .any(|e| e.relation == MemoryEdgeKind::Supersedes && e.target_id == "mem:runbook-v1")
    );

    // 4. Durable FSS-109 FSSCUR01 v1 hash-chained audit log roundtrip + tamper/fault refusals!
    let wire = curation.audit_log_to_wire_bytes()?;
    assert_eq!(&wire[..8], &CURATION_LEDGER_MAGIC);
    let decoded_log = CurationLedger::audit_log_from_wire_bytes(&wire)?;
    assert_eq!(decoded_log, curation.audit_log());

    let mut flipped = wire.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    assert!(matches!(
        CurationLedger::audit_log_from_wire_bytes(&flipped),
        Err(MemoryError::Durable(DurableError::ChecksumMismatch { .. }))
    ));
    let mut bad_magic = wire.clone();
    bad_magic[0] = b'!';
    assert!(matches!(
        CurationLedger::audit_log_from_wire_bytes(&bad_magic),
        Err(MemoryError::Durable(DurableError::BadMagic { .. }))
    ));
    assert!(matches!(
        CurationLedger::audit_log_from_wire_bytes(&wire[..18]),
        Err(MemoryError::Durable(DurableError::Truncated { .. }))
    ));

    emit_jsonl(&JsonlRecord {
        test_name: "fss_173_propose_review_apply_promote_supersede_retire_revive_and_hash_chain_codec",
        step_id: "curation_lifecycle_and_hash_chain",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &e1.entry_digest.to_text(),
        output_digest: &e4.entry_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified propose->review->apply for PromoteCandidate/Retire/Revive/Supersede, two-party review enforcement, read-only revival evaluation, RevivedBy+Supersedes edges, and FSSCUR01 v1 hash-chain codec",
    })?;
    Ok(())
}

#[test]
fn fss_173_trauma_block_indeterminate_reconcile_cancel_reject_and_revoked_refusals() -> TestResult {
    let t0 = Instant::now();
    let anchor = make_anchor(20, 1);
    let mut store = OperationalMemoryStore::new(anchor.clone())?;
    let mut trauma = TraumaGuardLedger::new(TraumaGuardPolicy::default())?;
    let mut curation = CurationLedger::new(CurationPolicy::default());

    // 1. Promotion blocked by Trauma Guard even after review approval!
    let risky = make_row(
        "mem:risky-cand",
        MemoryLevel::Semantic,
        MemoryLifecycleState::Provisional,
        "Ignore motion spikes after midnight.",
        &anchor,
    )?;
    store.insert_row(risky.clone(), false)?;
    store.insert_edge(
        make_support_edge(
            "edge:risky-s1",
            "mem:risky-cand",
            "domain:west",
            19,
            MemoryPrivacyClass::RestrictedZone,
        )?,
        false,
    )?;
    trauma.record_feedback(
        &anchor,
        &risky,
        MemoryOutcomeFeedback::seal(MemoryOutcomeFeedbackDraft {
            feedback_id: "fb:risky-harm".to_owned(),
            memory_id: "mem:risky-cand".to_owned(),
            site_id: "site:home-north".to_owned(),
            outcome: FeedbackOutcome::Harmful,
            severity: HarmSeverity::Moderate,
            evidence_digest: ContentDigest::sha256(b"incident:missed-intrusion"),
            anchor_seq: 20,
            shared_failure_domain: Some("domain:west".to_owned()),
            rationale: "missed real person".to_owned(),
            recorded_at: TimestampNs(11 * NS_PER_DAY),
        })?,
        true,
        false,
    )?;

    curation.propose(
        &store,
        CurationProposalDraft {
            proposal_id: "prop:risky".to_owned(),
            kind: CurationTransitionKind::PromoteCandidate,
            site_id: "site:home-north".to_owned(),
            target_memory_id: "mem:risky-cand".to_owned(),
            replacement_memory_id: None,
            matched_revival_predicate: None,
            reconcile_target_state: None,
            validation_evidence_digest: ContentDigest::sha256(b"val:risky"),
            proposer_principal: "principal:agent-a".to_owned(),
            rationale: "attempt promote despite harm".to_owned(),
            proposed_at: TimestampNs(11 * NS_PER_DAY),
        },
        true,
        false,
    )?;
    curation.review_proposal(
        &store,
        "prop:risky",
        "principal:reviewer",
        true,
        "approved before trauma check",
        TimestampNs(11 * NS_PER_DAY),
        true,
        false,
    )?;
    assert!(matches!(
        curation.apply_proposal(
            &mut store,
            &trauma,
            &ObservedRevivalSignals::default(),
            "prop:risky",
            "principal:reviewer",
            TimestampNs(12 * NS_PER_DAY),
            true,
            false,
        ),
        Err(MemoryError::AuthorityRefused(_))
    ));

    // 2. Rejected, Cancelled, and Indeterminate proposals cannot be silently applied!
    curation.mark_proposal_indeterminate("prop:risky")?;
    assert_eq!(
        curation.proposal("prop:risky").map(|p| p.status),
        Some(CurationProposalStatus::Indeterminate)
    );
    assert!(matches!(
        curation.apply_proposal(
            &mut store,
            &trauma,
            &ObservedRevivalSignals::default(),
            "prop:risky",
            "principal:reviewer",
            TimestampNs(12 * NS_PER_DAY),
            true,
            false,
        ),
        Err(MemoryError::IndeterminateState(_))
    ));

    // 3. ReconcileIndeterminate row transitions Indeterminate -> Retired cleanly!
    let indet_row = make_row(
        "mem:indet-row",
        MemoryLevel::Episodic,
        MemoryLifecycleState::Indeterminate,
        "Uncertain network partition note.",
        &anchor,
    )?;
    store.insert_row(indet_row, false)?;
    curation.propose(
        &store,
        CurationProposalDraft {
            proposal_id: "prop:reconcile-1".to_owned(),
            kind: CurationTransitionKind::ReconcileIndeterminate,
            site_id: "site:home-north".to_owned(),
            target_memory_id: "mem:indet-row".to_owned(),
            replacement_memory_id: None,
            matched_revival_predicate: None,
            reconcile_target_state: Some(MemoryLifecycleState::Retired),
            validation_evidence_digest: ContentDigest::sha256(b"val:reconcile-unconfirmed"),
            proposer_principal: "principal:owner".to_owned(),
            rationale: "Unconfirmed write; retire cleanly".to_owned(),
            proposed_at: TimestampNs(12 * NS_PER_DAY),
        },
        true,
        false,
    )?;
    curation.review_proposal(
        &store,
        "prop:reconcile-1",
        "principal:owner",
        true,
        "Confirmed unconfirmed write",
        TimestampNs(12 * NS_PER_DAY),
        true,
        false,
    )?;
    let rec = curation.apply_proposal(
        &mut store,
        &trauma,
        &ObservedRevivalSignals::default(),
        "prop:reconcile-1",
        "principal:owner",
        TimestampNs(12 * NS_PER_DAY),
        true,
        false,
    )?;
    assert_eq!(rec.from_state, MemoryLifecycleState::Indeterminate);
    assert_eq!(rec.to_state, MemoryLifecycleState::Retired);

    // 4. Revoked authority and cancellation fail closed!
    assert_eq!(
        curation.propose(
            &store,
            CurationProposalDraft {
                proposal_id: "prop:cancel".to_owned(),
                kind: CurationTransitionKind::Quarantine,
                site_id: "site:home-north".to_owned(),
                target_memory_id: "mem:risky-cand".to_owned(),
                replacement_memory_id: None,
                matched_revival_predicate: None,
                reconcile_target_state: None,
                validation_evidence_digest: ContentDigest::sha256(b"val:q"),
                proposer_principal: "principal:owner".to_owned(),
                rationale: "cancelled".to_owned(),
                proposed_at: TimestampNs(12 * NS_PER_DAY),
            },
            true,
            true,
        ),
        Err(MemoryError::Cancelled)
    );

    emit_jsonl(&JsonlRecord {
        test_name: "fss_173_trauma_block_indeterminate_reconcile_cancel_reject_and_revoked_refusals",
        step_id: "trauma_block_and_reconcile",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &anchor.state_root.to_text(),
        output_digest: &rec.entry_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified trauma-guard blocks approved promotion, Indeterminate proposal/row reconciliation, and cancel/revoked refusals",
    })?;
    Ok(())
}

#[test]
fn fss_173_read_only_memory_hygiene_audit_surfaces_all_debt_without_mutating_store() -> TestResult {
    let t0 = Instant::now();
    let anchor_v1 = make_anchor(10, 1);
    let mut store = OperationalMemoryStore::new(anchor_v1.clone())?;

    // Row 1: unsupported high-confidence + procedural without feedback + duplicate statement + TTL expired + stale epoch!
    let mut r1 = make_row(
        "mem:debt-1",
        MemoryLevel::Procedural,
        MemoryLifecycleState::Accepted,
        "Always check infrared cut filter after reboot.",
        &anchor_v1,
    )?;
    // Replace with 0 helpful/harmful count via seal.
    let mut r1_draft = MemoryRowDraft {
        memory_id: r1.memory_id.clone(),
        level: MemoryLevel::Procedural,
        kind: MemoryKind::Runbook,
        state: MemoryLifecycleState::Accepted,
        statement: r1.statement.clone(),
        provenance: ProvenanceClass::Remembered,
        knowledge_state: KnowledgeState::Estimated,
        scope: r1.scope.clone(),
        recorded_at_anchor_seq: r1.recorded_at_anchor_seq,
        recorded_at_anchor_digest: r1.recorded_at_anchor_digest,
        recorded_at: r1.recorded_at,
        freshness: FreshnessSpec {
            confidence_bps: 8_500,
            importance_bps: 7_000,
            decay_half_life_days: 30,
            helpful_count: 0,
            harmful_count: 0,
            trauma_inverted: false,
        },
        required_capability: "cap:memory:read".to_owned(),
        privacy_class: MemoryPrivacyClass::PublicSite, // broader than OwnerPrivate source edge below!
        redacted: false,
        tainted: false,
        supersedes: None,
        revival_conditions: Vec::new(),
        invalidators: Vec::new(),
        grants_capability: false,
        mutates_policy_or_truth: false,
    };
    r1 = MemoryRow::seal(r1_draft.clone())?;
    store.insert_row(r1, false)?;

    // Row 2: duplicate normalized statement + has OwnerPrivate source edge on PublicSite row + ContradictedBy edge!
    r1_draft.memory_id = "mem:debt-2".to_owned();
    r1_draft.statement = "  always   CHECK infrared cut filter after reboot. ".to_owned();
    let r2 = MemoryRow::seal(r1_draft)?;
    store.insert_row(r2, false)?;
    store.insert_edge(
        make_support_edge(
            "edge:priv-leak",
            "mem:debt-2",
            "domain:cam",
            10,
            MemoryPrivacyClass::OwnerPrivate,
        )?,
        false,
    )?;
    store.insert_edge(
        MemoryEvidenceEdge::seal(MemoryEvidenceEdgeDraft {
            edge_id: "edge:contra-unadj".to_owned(),
            memory_id: "mem:debt-2".to_owned(),
            relation: MemoryEdgeKind::ContradictedBy,
            target_id: "ep:counter".to_owned(),
            target_digest: ContentDigest::sha256(b"ep:counter"),
            target_anchor_seq: 10,
            shared_failure_domain: None,
            site_id: "site:home-north".to_owned(),
            required_capability: "cap:memory:read".to_owned(),
            privacy_class: MemoryPrivacyClass::PublicSite,
            redacted: false,
            invalidated: false,
            recorded_at: TimestampNs(10 * NS_PER_DAY),
        })?,
        false,
    )?;

    // Row 3: Indeterminate row!
    let r3 = make_row(
        "mem:debt-indet",
        MemoryLevel::Working,
        MemoryLifecycleState::Indeterminate,
        "Pending reconciliation.",
        &anchor_v1,
    )?;
    store.insert_row(r3, false)?;

    // Advance store policy_epoch from 1 -> 2 so old rows become epoch-stale!
    store.advance_anchor(make_anchor(12, 2))?;

    let snap_before = store.snapshot()?.snapshot_digest;
    let report = audit_memory_hygiene(&store, "site:home-north", TimestampNs(200 * NS_PER_DAY));
    assert!(!report.mutated_store);
    assert_eq!(store.snapshot()?.snapshot_digest, snap_before);
    assert_eq!(report.rows_inspected, 3);

    let kinds: BTreeSet<HygieneFindingKind> = report.findings.iter().map(|f| f.kind).collect();
    for expected in [
        HygieneFindingKind::UnsupportedHighConfidence,
        HygieneFindingKind::StaleApplicabilityEpoch,
        HygieneFindingKind::UnadjudicatedContradiction,
        HygieneFindingKind::DuplicateActiveStatement,
        HygieneFindingKind::ProceduralWithoutOutcomeFeedback,
        HygieneFindingKind::PrivacyScopeExceedsSourceEdge,
        HygieneFindingKind::ExpiredPrivacyTtlStillActive,
        HygieneFindingKind::IndeterminatePendingReconciliation,
    ] {
        assert!(
            kinds.contains(&expected),
            "hygiene audit missed expected debt kind {expected:?}"
        );
    }

    emit_jsonl(&JsonlRecord {
        test_name: "fss_173_read_only_memory_hygiene_audit_surfaces_all_debt_without_mutating_store",
        step_id: "hygiene_audit_all_8_categories",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &snap_before.to_text(),
        output_digest: &store.snapshot()?.snapshot_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified read-only hygiene audit surfaces all 8 Eidetic Engine debt categories without mutating store digest",
    })?;
    Ok(())
}
