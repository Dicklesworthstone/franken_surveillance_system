#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `FSS-171` (`fss-x4a.23.21`) Contract, Property, Metamorphic Non-Interference, Fault,
//! Cancel, Crash/Restart, Stale-Anchor, Privacy & Durable Codec Test Suite for Typed Operational
//! Memory Rows and Evidence Edges.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::durable::DurableError;
use fss_core::{ContentDigest, KnowledgeState, LedgerAnchor, ProvenanceClass, TimestampNs};
use fss_search::memory::{
    ApplicabilityScope, FreshnessSpec, MEMORY_EDGE_MAGIC, MEMORY_ROW_MAGIC, MEMORY_SNAPSHOT_MAGIC,
    MEMORY_TIE_BREAK_RULE, MemoryAbsenceBoundary, MemoryAccessScope, MemoryEdgeKind, MemoryError,
    MemoryEvidenceEdge, MemoryEvidenceEdgeDraft, MemoryKind, MemoryLevel, MemoryLifecycleState,
    MemoryPrivacyClass, MemoryProjectionQuery, MemoryRecoveryGuidance, MemoryRow, MemoryRowDraft,
    OperationalMemorySnapshot, OperationalMemoryStore,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const BEAD_ID: &str = "FSS-171";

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
    let path = Path::new(&dir).join(format!("fss_171_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"corr-{}-{}\",\"plane\":\"{}\",\"seed\":171,\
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

fn anchor_at(seq: u64, policy_epoch: u64, privacy_epoch: u64) -> LedgerAnchor {
    LedgerAnchor {
        site_lineage: "site:home-north".to_owned(),
        ledger_epoch: 1,
        commit_sequence: seq,
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch,
        privacy_epoch,
        state_root: ContentDigest::sha256(
            format!("root:{seq}:{policy_epoch}:{privacy_epoch}").as_bytes(),
        ),
    }
}

fn base_row_draft(id: &str, site: &str, zone: &str, anchor: &LedgerAnchor) -> MemoryRowDraft {
    let mut zones = BTreeSet::new();
    zones.insert(zone.to_owned());
    let mut devices = BTreeSet::new();
    devices.insert("cam:west-gate:fw-2.4".to_owned());
    let mut models = BTreeSet::new();
    models.insert("model:yolox-v2".to_owned());
    let mut firmware = BTreeSet::new();
    firmware.insert("fw:2.4.1".to_owned());

    MemoryRowDraft {
        memory_id: id.to_owned(),
        level: MemoryLevel::Semantic,
        kind: MemoryKind::BenignRoutine,
        state: MemoryLifecycleState::Accepted,
        statement: "Sunset tree shadow triggers recurring hard-negative motion near west gate."
            .to_owned(),
        provenance: ProvenanceClass::Remembered,
        knowledge_state: KnowledgeState::Estimated,
        scope: ApplicabilityScope {
            site_id: site.to_owned(),
            zone_ids: zones,
            device_generations: devices,
            model_generations: models,
            firmware_generations: firmware,
            valid_from_ns: TimestampNs(1_000),
            valid_until_ns: None,
            privacy_ttl_until_ns: TimestampNs(9_000_000),
            policy_epoch: anchor.policy_epoch,
            privacy_epoch: anchor.privacy_epoch,
        },
        recorded_at_anchor_seq: anchor.commit_sequence,
        recorded_at_anchor_digest: anchor.state_root,
        recorded_at: TimestampNs(2_000),
        freshness: FreshnessSpec {
            confidence_bps: 7_500,
            importance_bps: 6_000,
            decay_half_life_days: 30,
            helpful_count: 3,
            harmful_count: 0,
            trauma_inverted: false,
        },
        required_capability: "cap:memory:read".to_owned(),
        privacy_class: MemoryPrivacyClass::RestrictedZone,
        redacted: false,
        tainted: false,
        supersedes: None,
        revival_conditions: vec!["foliage_trimmed".to_owned()],
        invalidators: vec!["camera_pose_changed".to_owned()],
        grants_capability: false,
        mutates_policy_or_truth: false,
    }
}

fn base_edge_draft(
    edge_id: &str,
    memory_id: &str,
    relation: MemoryEdgeKind,
    target_id: &str,
    target_digest: ContentDigest,
    site: &str,
    seq: u64,
) -> MemoryEvidenceEdgeDraft {
    MemoryEvidenceEdgeDraft {
        edge_id: edge_id.to_owned(),
        memory_id: memory_id.to_owned(),
        relation,
        target_id: target_id.to_owned(),
        target_digest,
        target_anchor_seq: seq,
        shared_failure_domain: Some("domain:cam-west-gate".to_owned()),
        site_id: site.to_owned(),
        required_capability: "cap:memory:read".to_owned(),
        privacy_class: MemoryPrivacyClass::RestrictedZone,
        redacted: false,
        invalidated: false,
        recorded_at: TimestampNs(2_100),
    }
}

fn base_access(site: &str, anchor: &LedgerAnchor) -> MemoryAccessScope {
    let mut caps = BTreeSet::new();
    caps.insert("cap:memory:read".to_owned());
    MemoryAccessScope {
        principal: "principal:agent-investigator".to_owned(),
        site_id: site.to_owned(),
        granted_capabilities: caps,
        max_privacy_class: MemoryPrivacyClass::RestrictedZone,
        expected_policy_epoch: anchor.policy_epoch,
        expected_privacy_epoch: anchor.privacy_epoch,
        as_of_ns: TimestampNs(5_000),
        authority_active: true,
        cancelled: false,
    }
}

#[test]
fn fss_171_provenance_authority_secret_state_and_refusal_matrix() -> TestResult {
    let t0 = Instant::now();
    let anchor = anchor_at(10, 1, 1);

    // 1. Provenance laundering refusal: memory MUST ALWAYS be ProvenanceClass::Remembered!
    for forbidden_prov in [
        ProvenanceClass::Observed,
        ProvenanceClass::Derived,
        ProvenanceClass::Predicted,
        ProvenanceClass::OperatorAsserted,
        ProvenanceClass::VendorClaimed,
        ProvenanceClass::Policy,
    ] {
        let mut d = base_row_draft("mem:launder", "site:home-north", "zone:west-gate", &anchor);
        d.provenance = forbidden_prov;
        let err = MemoryRow::seal(d)
            .err()
            .ok_or("expected provenance laundering refusal")?;
        assert!(matches!(err, MemoryError::AuthorityRefused(_)));
        assert_eq!(err.guidance(), MemoryRecoveryGuidance::ReauthorizeScope);
    }

    // 2. INV-080 / INV-035: grants_capability=true and mutates_policy_or_truth=true MUST fail closed!
    let mut d_cap = base_row_draft("mem:cap", "site:home-north", "zone:west-gate", &anchor);
    d_cap.grants_capability = true;
    assert!(matches!(
        MemoryRow::seal(d_cap),
        Err(MemoryError::AuthorityRefused(_))
    ));
    let mut d_pol = base_row_draft("mem:pol", "site:home-north", "zone:west-gate", &anchor);
    d_pol.mutates_policy_or_truth = true;
    assert!(matches!(
        MemoryRow::seal(d_pol),
        Err(MemoryError::AuthorityRefused(_))
    ));

    // 3. Raw secret leakage in statement text MUST fail closed!
    for secret_text in [
        "Use Bearer eyJhbGciOiJIUzI1NiJ9 to access stream",
        "Camera URL rtsp://admin:hunter2@10.0.0.5/stream1",
        "Fallback password=supersecretvalue for recovery",
    ] {
        let mut d_sec = base_row_draft("mem:sec", "site:home-north", "zone:west-gate", &anchor);
        d_sec.statement = secret_text.to_owned();
        let err = MemoryRow::seal(d_sec)
            .err()
            .ok_or("expected raw secret refusal")?;
        assert!(matches!(err, MemoryError::InvalidInput(_)));
        assert_eq!(err.guidance(), MemoryRecoveryGuidance::RepairInput);
    }

    // 4. All 11 distinct non-flattened lifecycle states survive seal + FSS-109 durable wire roundtrip!
    let all_states = [
        MemoryLifecycleState::Staged,
        MemoryLifecycleState::Accepted,
        MemoryLifecycleState::Provisional,
        MemoryLifecycleState::Derived,
        MemoryLifecycleState::Superseded,
        MemoryLifecycleState::Retired,
        MemoryLifecycleState::Revived,
        MemoryLifecycleState::Quarantined,
        MemoryLifecycleState::Cancelled,
        MemoryLifecycleState::Failed,
        MemoryLifecycleState::Indeterminate,
    ];
    for (idx, st) in all_states.iter().enumerate() {
        let mut d = base_row_draft(
            &format!("mem:state-{idx}"),
            "site:home-north",
            "zone:west-gate",
            &anchor,
        );
        d.state = *st;
        let row = MemoryRow::seal(d)?;
        let wire = row.to_wire_bytes()?;
        assert_eq!(&wire[..8], &MEMORY_ROW_MAGIC);
        let decoded = MemoryRow::from_wire_bytes(&wire)?;
        assert_eq!(decoded, row);
        assert_eq!(decoded.state, *st);
    }

    // 5. Store-level refusals: cancelled mutation, stale future anchor, duplicate conflict,
    //    idempotent exact replay, orphan edge, cross-site edge, Indeterminate backing refusal!
    let mut store = OperationalMemoryStore::new(anchor.clone())?;
    let row = MemoryRow::seal(base_row_draft(
        "mem:001",
        "site:home-north",
        "zone:west-gate",
        &anchor,
    ))?;
    assert_eq!(
        store.insert_row(row.clone(), true),
        Err(MemoryError::Cancelled)
    );
    store.insert_row(row.clone(), false)?;
    // Exact-digest replay is idempotent!
    store.insert_row(row.clone(), false)?;
    // Conflicting content under same memory_id fails closed!
    let mut conflict = base_row_draft("mem:001", "site:home-north", "zone:west-gate", &anchor);
    conflict.statement = "Conflicting rewrite attempt".to_owned();
    assert!(matches!(
        store.insert_row(MemoryRow::seal(conflict)?, false),
        Err(MemoryError::DuplicateConflict(_))
    ));

    // Orphan edge fails closed; cross-site edge fails closed!
    let orphan = MemoryEvidenceEdge::seal(base_edge_draft(
        "edge:orphan",
        "mem:missing",
        MemoryEdgeKind::SupportedBy,
        "ev:1",
        ContentDigest::sha256(b"ev:1"),
        "site:home-north",
        10,
    ))?;
    assert!(matches!(
        store.insert_edge(orphan, false),
        Err(MemoryError::NotFound(_))
    ));
    let cross_site = MemoryEvidenceEdge::seal(base_edge_draft(
        "edge:cross",
        "mem:001",
        MemoryEdgeKind::SupportedBy,
        "ev:2",
        ContentDigest::sha256(b"ev:2"),
        "site:other-property",
        10,
    ))?;
    assert!(matches!(
        store.insert_edge(cross_site, false),
        Err(MemoryError::AuthorityRefused(_))
    ));

    // Indeterminate row fails verify_acceptance_backing with ReconcileIndeterminate guidance!
    let mut indet_draft = base_row_draft("mem:indet", "site:home-north", "zone:west-gate", &anchor);
    indet_draft.state = MemoryLifecycleState::Indeterminate;
    store.insert_row(MemoryRow::seal(indet_draft)?, false)?;
    let indet_err = store
        .verify_acceptance_backing("mem:indet")
        .err()
        .ok_or("expected Indeterminate refusal")?;
    assert!(matches!(indet_err, MemoryError::IndeterminateState(_)));
    assert_eq!(
        indet_err.guidance(),
        MemoryRecoveryGuidance::ReconcileIndeterminate
    );

    emit_jsonl(&JsonlRecord {
        test_name: "fss_171_provenance_authority_secret_state_and_refusal_matrix",
        step_id: "invariants_and_refusal_matrix",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &anchor.state_root.to_text(),
        output_digest: &store.snapshot()?.snapshot_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified Remembered provenance enforcement, INV-080/035 authority refusal, secret-leak refusal, all 11 lifecycle states, idempotent replay, conflict/orphan/cross-site/Indeterminate refusals",
    })?;
    Ok(())
}

#[test]
fn fss_171_prefiltered_noninterference_contradictions_and_source_invalidation() -> TestResult {
    let t0 = Instant::now();
    let anchor = anchor_at(25, 2, 3);
    let mut base_store = OperationalMemoryStore::new(anchor.clone())?;

    // Authorized routine + independent evidence edges + explicit counterexample contradiction!
    let src_digest_a = ContentDigest::sha256(b"source:clip-west-1");
    let src_digest_b = ContentDigest::sha256(b"source:clip-west-2-intrusion");

    let routine = MemoryRow::seal(base_row_draft(
        "mem:routine-raccoon",
        "site:home-north",
        "zone:west-gate",
        &anchor,
    ))?;
    let mut counter_draft = base_row_draft(
        "mem:counter-intrusion",
        "site:home-north",
        "zone:west-gate",
        &anchor,
    );
    counter_draft.kind = MemoryKind::Counterexample;
    counter_draft.statement =
        "Real intrusion occurred at west gate at dusk; NEVER suppress alerts as raccoon routine."
            .to_owned();
    counter_draft.freshness.importance_bps = 9_500;
    counter_draft.freshness.confidence_bps = 9_000;
    let counter = MemoryRow::seal(counter_draft)?;

    base_store.insert_row(routine, false)?;
    base_store.insert_row(counter, false)?;

    let e_sup1 = MemoryEvidenceEdge::seal(base_edge_draft(
        "edge:sup-1",
        "mem:routine-raccoon",
        MemoryEdgeKind::SupportedBy,
        "ep:sunset-1",
        src_digest_a,
        "site:home-north",
        20,
    ))?;
    let mut e_sup2_draft = base_edge_draft(
        "edge:sup-2",
        "mem:routine-raccoon",
        MemoryEdgeKind::SupportedBy,
        "ep:sunset-2",
        ContentDigest::sha256(b"source:clip-east-3"),
        "site:home-north",
        21,
    );
    e_sup2_draft.shared_failure_domain = Some("domain:cam-east-corroborator".to_owned());
    let e_sup2 = MemoryEvidenceEdge::seal(e_sup2_draft)?;
    let e_contra = MemoryEvidenceEdge::seal(base_edge_draft(
        "edge:contra-1",
        "mem:routine-raccoon",
        MemoryEdgeKind::ContradictedBy,
        "mem:counter-intrusion",
        src_digest_b,
        "site:home-north",
        24,
    ))?;
    base_store.insert_edge(e_sup1, false)?;
    base_store.insert_edge(e_sup2, false)?;
    base_store.insert_edge(e_contra, false)?;

    assert_eq!(
        base_store.verify_acceptance_backing("mem:routine-raccoon")?,
        2
    );

    let access = base_access("site:home-north", &anchor);
    let query = MemoryProjectionQuery {
        zone_id: Some("zone:west-gate".to_owned()),
        device_generation: None,
        model_generation: None,
        level: None,
        kind: None,
        include_historical_states: false,
        limit: 16,
        max_work_units: 64,
    };

    let baseline = base_store.query_projection(&access, &query)?;
    assert!(!baseline.certifies_physical_absence);
    assert!(!baseline.grants_effect_authority);
    assert_eq!(baseline.tie_break_rule, MEMORY_TIE_BREAK_RULE);
    assert_eq!(
        baseline.absence_boundary,
        MemoryAbsenceBoundary::MatchesFound
    );
    assert_eq!(baseline.entries.len(), 2);
    // Counterexample has higher importance_bps so CGSE surfaces it FIRST and marks cautionary!
    assert_eq!(baseline.entries[0].row.memory_id, "mem:counter-intrusion");
    assert_eq!(baseline.cautionary_row_ids, vec!["mem:counter-intrusion"]);
    // Routine keeps its 2 independent support domains AND its ContradictedBy adverse edge!
    assert_eq!(baseline.entries[1].row.memory_id, "mem:routine-raccoon");
    assert_eq!(baseline.entries[1].independent_support_domains, 2);
    assert_eq!(baseline.entries[1].adverse_edges.len(), 1);
    assert_eq!(
        baseline.entries[1].adverse_edges[0].relation,
        MemoryEdgeKind::ContradictedBy
    );

    // METAMORPHIC STRICT NON-INTERFERENCE PROOF (`INV-068` / `INV-069`):
    // Add 5 hidden rows + edges (cross-site, OwnerPrivate, missing capability, redacted, TTL-expired)
    // and verify the projection is 100% BIT-IDENTICAL including work_units_used & result_digest!
    let mut augmented = base_store.clone();
    let mut hidden_cross_site = base_row_draft(
        "mem:hidden-site",
        "site:neighbor-property",
        "zone:west-gate",
        &anchor,
    );
    hidden_cross_site.freshness.importance_bps = 10_000;
    augmented.insert_row(MemoryRow::seal(hidden_cross_site)?, false)?;

    let mut hidden_priv = base_row_draft(
        "mem:hidden-owner-priv",
        "site:home-north",
        "zone:west-gate",
        &anchor,
    );
    hidden_priv.privacy_class = MemoryPrivacyClass::OwnerPrivate;
    hidden_priv.freshness.importance_bps = 10_000;
    augmented.insert_row(MemoryRow::seal(hidden_priv)?, false)?;

    let mut hidden_cap = base_row_draft(
        "mem:hidden-cap",
        "site:home-north",
        "zone:west-gate",
        &anchor,
    );
    hidden_cap.required_capability = "cap:memory:admin-only".to_owned();
    augmented.insert_row(MemoryRow::seal(hidden_cap)?, false)?;

    let mut hidden_redacted = base_row_draft(
        "mem:hidden-redacted",
        "site:home-north",
        "zone:west-gate",
        &anchor,
    );
    hidden_redacted.redacted = true;
    augmented.insert_row(MemoryRow::seal(hidden_redacted)?, false)?;

    let mut hidden_ttl = base_row_draft(
        "mem:hidden-ttl-expired",
        "site:home-north",
        "zone:west-gate",
        &anchor,
    );
    hidden_ttl.scope.privacy_ttl_until_ns = TimestampNs(4_999); // < as_of_ns=5_000!
    augmented.insert_row(MemoryRow::seal(hidden_ttl)?, false)?;

    let mut hidden_edge = base_edge_draft(
        "edge:hidden-owner-edge",
        "mem:routine-raccoon",
        MemoryEdgeKind::SupportedBy,
        "ev:secret-owner",
        ContentDigest::sha256(b"ev:secret-owner"),
        "site:home-north",
        22,
    );
    hidden_edge.privacy_class = MemoryPrivacyClass::OwnerPrivate;
    augmented.insert_edge(MemoryEvidenceEdge::seal(hidden_edge)?, false)?;

    let after_hidden = augmented.query_projection(&access, &query)?;
    assert_eq!(after_hidden, baseline);
    assert_eq!(after_hidden.work_units_used, baseline.work_units_used);
    assert_eq!(after_hidden.result_digest, baseline.result_digest);

    // Absence boundary honesty: querying an unmatched zone returns UncertifiedNoMatches with
    // certifies_physical_absence == false!
    let mut empty_q = query.clone();
    empty_q.zone_id = Some("zone:unobserved-garage".to_owned());
    let empty_res = base_store.query_projection(&access, &empty_q)?;
    assert_eq!(
        empty_res.absence_boundary,
        MemoryAbsenceBoundary::UncertifiedNoMatches
    );
    assert!(!empty_res.certifies_physical_absence);

    // Source-evidence deletion cascade (`EIDETIC_ENGINE_CLI.md` §12.6): deleting `src_digest_a`
    // invalidates `edge:sup-1` and marks `mem:routine-raccoon` Stale without erasing audit history!
    let inv_report =
        base_store.invalidate_by_source_digest(src_digest_a, "owner_retention_delete", false)?;
    assert_eq!(inv_report.invalidated_edge_ids, vec!["edge:sup-1"]);
    assert_eq!(inv_report.affected_memory_ids, vec!["mem:routine-raccoon"]);
    let post_inv = base_store.query_projection(&access, &query)?;
    let routine_entry = post_inv
        .entries
        .iter()
        .find(|e| e.row.memory_id == "mem:routine-raccoon")
        .ok_or("expected invalidated routine to remain auditable")?;
    assert_eq!(routine_entry.row.knowledge_state, KnowledgeState::Stale);
    assert!(routine_entry.stale_or_invalidated);
    assert_eq!(routine_entry.independent_support_domains, 1);

    // Stale caller epoch, revoked authority, cancelled query, and tight work budget all fail closed!
    let mut stale_access = access.clone();
    stale_access.expected_policy_epoch = 1; // store is at policy_epoch = 2!
    assert!(matches!(
        base_store.query_projection(&stale_access, &query),
        Err(MemoryError::StaleAnchor(_))
    ));
    let mut rev_access = access.clone();
    rev_access.authority_active = false;
    assert!(matches!(
        base_store.query_projection(&rev_access, &query),
        Err(MemoryError::AuthorityRefused(_))
    ));
    let mut cancel_access = access.clone();
    cancel_access.cancelled = true;
    assert_eq!(
        base_store.query_projection(&cancel_access, &query),
        Err(MemoryError::Cancelled)
    );
    let mut tiny_budget = query;
    tiny_budget.max_work_units = 1;
    assert!(matches!(
        base_store.query_projection(&access, &tiny_budget),
        Err(MemoryError::BudgetExceeded {
            bound: "query.max_work_units",
            ..
        })
    ));

    emit_jsonl(&JsonlRecord {
        test_name: "fss_171_prefiltered_noninterference_contradictions_and_source_invalidation",
        step_id: "noninterference_contradictions_and_invalidation",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &baseline.result_digest.to_text(),
        output_digest: &post_inv.result_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified bit-identical pre-filtered non-interference across 6 hidden/unauthorized/cross-site/TTL-expired records, ContradictedBy preservation, UncertifiedNoMatches absence boundary, source deletion cascade, and stale/revoked/cancel/budget refusals",
    })?;
    Ok(())
}

#[test]
fn fss_171_durable_fss109_codec_crash_restart_and_reordered_replay_equivalence() -> TestResult {
    let t0 = Instant::now();
    let anchor = anchor_at(50, 3, 4);
    let r1 = MemoryRow::seal(base_row_draft(
        "mem:a",
        "site:home-north",
        "zone:front",
        &anchor,
    ))?;
    let mut r2_draft = base_row_draft("mem:b", "site:home-north", "zone:back", &anchor);
    r2_draft.level = MemoryLevel::Procedural;
    r2_draft.kind = MemoryKind::Runbook;
    r2_draft.statement = "Seal staged media root before restarting adapter generation.".to_owned();
    let r2 = MemoryRow::seal(r2_draft)?;

    let e1 = MemoryEvidenceEdge::seal(base_edge_draft(
        "edge:01",
        "mem:a",
        MemoryEdgeKind::AppliesToZone,
        "zone:front",
        ContentDigest::sha256(b"zone:front"),
        "site:home-north",
        40,
    ))?;
    let e2 = MemoryEvidenceEdge::seal(base_edge_draft(
        "edge:02",
        "mem:b",
        MemoryEdgeKind::FailedUnder,
        "fault:unsealed-restart",
        ContentDigest::sha256(b"fault:unsealed-restart"),
        "site:home-north",
        45,
    ))?;

    // Order-independence / metamorphic replay: inserting rows & edges in reversed order yields
    // BIT-IDENTICAL snapshot digest and wire bytes!
    let mut s_fwd = OperationalMemoryStore::new(anchor.clone())?;
    s_fwd.insert_row(r1.clone(), false)?;
    s_fwd.insert_row(r2.clone(), false)?;
    s_fwd.insert_edge(e1.clone(), false)?;
    s_fwd.insert_edge(e2.clone(), false)?;

    let mut s_rev = OperationalMemoryStore::new(anchor)?;
    s_rev.insert_row(r2, false)?;
    s_rev.insert_row(r1, false)?;
    s_rev.insert_edge(e2.clone(), false)?;
    s_rev.insert_edge(e1, false)?;

    let snap_fwd = s_fwd.snapshot()?;
    let snap_rev = s_rev.snapshot()?;
    assert_eq!(snap_fwd.snapshot_digest, snap_rev.snapshot_digest);

    // Durable FSS-109 envelope roundtrip (snapshot + individual edge) & crash/restart recovery!
    let edge_wire = e2.to_wire_bytes()?;
    assert_eq!(&edge_wire[..8], &MEMORY_EDGE_MAGIC);
    assert_eq!(MemoryEvidenceEdge::from_wire_bytes(&edge_wire)?, e2);

    let snap_wire = snap_fwd.to_wire_bytes()?;
    assert_eq!(&snap_wire[..8], &MEMORY_SNAPSHOT_MAGIC);
    assert_eq!(snap_wire, snap_rev.to_wire_bytes()?);
    let recovered_snap = OperationalMemorySnapshot::from_wire_bytes(&snap_wire)?;
    let recovered_store = OperationalMemoryStore::from_snapshot(recovered_snap)?;
    assert_eq!(recovered_store, s_fwd);

    // Fault injection on durable FSS-109 binary frame: bad magic, unknown version, 1-byte tamper,
    // truncation, and trailing bytes MUST all fail closed!
    let mut bad_magic = snap_wire.clone();
    bad_magic[0] = b'Z';
    assert!(matches!(
        OperationalMemorySnapshot::from_wire_bytes(&bad_magic),
        Err(MemoryError::Durable(DurableError::BadMagic { .. }))
    ));
    let mut bad_ver = snap_wire.clone();
    bad_ver[11] = 77;
    assert!(matches!(
        OperationalMemorySnapshot::from_wire_bytes(&bad_ver),
        Err(MemoryError::Durable(DurableError::UnknownVersion {
            actual: 77,
            ..
        }))
    ));
    let mut tampered = snap_wire.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert!(matches!(
        OperationalMemorySnapshot::from_wire_bytes(&tampered),
        Err(MemoryError::Durable(DurableError::ChecksumMismatch { .. }))
    ));
    assert!(matches!(
        OperationalMemorySnapshot::from_wire_bytes(&snap_wire[..20]),
        Err(MemoryError::Durable(DurableError::Truncated { .. }))
    ));
    let mut trailing = snap_wire.clone();
    trailing.push(0xAA);
    assert!(matches!(
        OperationalMemorySnapshot::from_wire_bytes(&trailing),
        Err(MemoryError::Durable(DurableError::TrailingBytes { .. }))
    ));

    emit_jsonl(&JsonlRecord {
        test_name: "fss_171_durable_fss109_codec_crash_restart_and_reordered_replay_equivalence",
        step_id: "durable_codec_crash_restart_and_reorder",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &snap_fwd.snapshot_digest.to_text(),
        output_digest: &recovered_store.snapshot()?.snapshot_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified reordered replay byte-equivalence, FSSMEMS1/FSSMEME1 FSS-109 durable crash/restart recovery, and bad-magic/version/tamper/truncation/trailing-bytes refusals",
    })?;
    Ok(())
}
