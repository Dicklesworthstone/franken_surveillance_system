#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `FSS-174` (`fss-x4a.23.24`) Contract, Determinism, Non-Interference, Critical Preservation,
//! Quota/Redundancy/Budget, `SemanticCompressionReceipt`, and Durable Codec Test Suite for
//! Deterministic Operational Memory Context Packs with Score Ledger and Pack Hash.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::durable::DurableError;
use fss_core::{
    CompressionStopReason, ContentDigest, KnowledgeState, LedgerAnchor, ProvenanceClass,
    TimestampNs,
};
use fss_search::context_pack::{
    CONTEXT_PACK_MAGIC, CONTEXT_PACK_TIE_BREAK_RULE, ContextPackBudgets, ContextPackQuotas,
    ContextPackRequest, DeterministicContextPack, SelectionDecision,
    build_deterministic_context_pack,
};
use fss_search::memory::{
    ApplicabilityScope, FreshnessSpec, MemoryAccessScope, MemoryError, MemoryKind, MemoryLevel,
    MemoryLifecycleState, MemoryPrivacyClass, MemoryRow, MemoryRowDraft, OperationalMemoryStore,
};
use fss_search::memory_guard::{NS_PER_DAY, TraumaGuardLedger, TraumaGuardPolicy};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const BEAD_ID: &str = "FSS-174";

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
    let path = Path::new(&dir).join(format!("fss_174_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"corr-{}-{}\",\"plane\":\"{}\",\"seed\":174,\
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

fn make_anchor(seq: u64) -> LedgerAnchor {
    LedgerAnchor {
        site_lineage: "site:home-north".to_owned(),
        ledger_epoch: 1,
        commit_sequence: seq,
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch: 1,
        privacy_epoch: 1,
        state_root: ContentDigest::sha256(format!("root:{seq}").as_bytes()),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_row(
    id: &str,
    site: &str,
    level: MemoryLevel,
    kind: MemoryKind,
    statement: &str,
    confidence_bps: u16,
    importance_bps: u16,
    privacy: MemoryPrivacyClass,
    cap: &str,
    anchor: &LedgerAnchor,
) -> TestResult<MemoryRow> {
    let mut zones = BTreeSet::new();
    zones.insert("zone:west-gate".to_owned());
    Ok(MemoryRow::seal(MemoryRowDraft {
        memory_id: id.to_owned(),
        level,
        kind,
        state: MemoryLifecycleState::Accepted,
        statement: statement.to_owned(),
        provenance: ProvenanceClass::Remembered,
        knowledge_state: KnowledgeState::Estimated,
        scope: ApplicabilityScope {
            site_id: site.to_owned(),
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
            importance_bps,
            decay_half_life_days: 30,
            helpful_count: 1,
            harmful_count: 0,
            trauma_inverted: kind == MemoryKind::AntiPattern,
        },
        required_capability: cap.to_owned(),
        privacy_class: privacy,
        redacted: false,
        tainted: false,
        supersedes: None,
        revival_conditions: Vec::new(),
        invalidators: Vec::new(),
        grants_capability: false,
        mutates_policy_or_truth: false,
    })?)
}

fn make_access(anchor: &LedgerAnchor) -> MemoryAccessScope {
    let mut caps = BTreeSet::new();
    caps.insert("cap:memory:read".to_owned());
    MemoryAccessScope {
        principal: "principal:agent-investigator".to_owned(),
        site_id: "site:home-north".to_owned(),
        granted_capabilities: caps,
        max_privacy_class: MemoryPrivacyClass::RestrictedZone,
        expected_policy_epoch: anchor.policy_epoch,
        expected_privacy_epoch: anchor.privacy_epoch,
        as_of_ns: TimestampNs(15 * NS_PER_DAY),
        authority_active: true,
        cancelled: false,
    }
}

#[test]
fn fss_174_byte_stable_pack_hash_score_ledger_quotas_redundancy_and_compression_receipt()
-> TestResult {
    let t0 = Instant::now();
    let anchor = make_anchor(30);
    let trauma = TraumaGuardLedger::new(TraumaGuardPolicy::default())?;

    let rows = vec![
        make_row(
            "mem:anti-1",
            "site:home-north",
            MemoryLevel::Procedural,
            MemoryKind::AntiPattern,
            "AVOID restarting west gate adapter before sealing staged media root.",
            9_000,
            9_500,
            MemoryPrivacyClass::RestrictedZone,
            "cap:memory:read",
            &anchor,
        )?,
        make_row(
            "mem:sem-1",
            "site:home-north",
            MemoryLevel::Semantic,
            MemoryKind::BenignRoutine,
            "West gate sunset tree shadow produces recurring motion glare at dusk.",
            8_500,
            7_500,
            MemoryPrivacyClass::RestrictedZone,
            "cap:memory:read",
            &anchor,
        )?,
        make_row(
            "mem:sem-dup",
            "site:home-north",
            MemoryLevel::Semantic,
            MemoryKind::BenignRoutine,
            "West gate sunset tree shadow produces recurring motion glare at dusk!",
            7_500,
            6_500,
            MemoryPrivacyClass::RestrictedZone,
            "cap:memory:read",
            &anchor,
        )?,
        make_row(
            "mem:sem-quota-2",
            "site:home-north",
            MemoryLevel::Semantic,
            MemoryKind::DeviceQuirk,
            "West gate IR illuminator switches cleanly ten minutes after civil twilight.",
            7_000,
            6_000,
            MemoryPrivacyClass::RestrictedZone,
            "cap:memory:read",
            &anchor,
        )?,
        make_row(
            "mem:proc-1",
            "site:home-north",
            MemoryLevel::Procedural,
            MemoryKind::Runbook,
            "Corroborate west gate dusk motion with driveway thermal camera before alerting.",
            8_000,
            8_000,
            MemoryPrivacyClass::RestrictedZone,
            "cap:memory:read",
            &anchor,
        )?,
    ];

    // Insert in forward AND reversed orders into two stores -> MUST produce BIT-IDENTICAL pack_hash!
    let mut store_fwd = OperationalMemoryStore::new(anchor.clone())?;
    for r in &rows {
        store_fwd.insert_row(r.clone(), false)?;
    }
    let mut store_rev = OperationalMemoryStore::new(anchor.clone())?;
    for r in rows.iter().rev() {
        store_rev.insert_row(r.clone(), false)?;
    }

    let access = make_access(&anchor);
    let req = ContextPackRequest {
        pack_id: "pack-west-gate-001".to_owned(),
        view_id: "AVIEW-002".to_owned(),
        task_focus: "investigate west gate dusk motion alert".to_owned(),
        zone_id: Some("zone:west-gate".to_owned()),
        device_generation: None,
        model_generation: None,
        firmware_generation: None,
        budgets: ContextPackBudgets {
            max_tokens: 512,
            max_bytes: 2_048,
            max_items: 16,
            max_work_units: 256,
        },
        quotas: ContextPackQuotas {
            max_cautionary_items: 4,
            max_procedural_items: 2,
            max_episodic_items: 2,
            max_semantic_items: 1, // forces `mem:sem-quota-2` into OmittedQuota with ExpansionHandle!
            max_working_items: 2,
            max_redundancy_jaccard_bps: 7_500, // forces `mem:sem-dup` into OmittedRedundant!
        },
    };

    let pack_fwd = build_deterministic_context_pack(&store_fwd, &trauma, &access, &req)?;
    let pack_rev = build_deterministic_context_pack(&store_rev, &trauma, &access, &req)?;

    assert_eq!(pack_fwd.pack_hash, pack_rev.pack_hash);
    assert_eq!(pack_fwd, pack_rev);
    assert_eq!(pack_fwd.tie_break_rule, CONTEXT_PACK_TIE_BREAK_RULE);
    assert!(!pack_fwd.certifies_physical_absence);
    assert!(!pack_fwd.grants_effect_authority);
    assert!(!pack_fwd.mutates_policy_or_truth);

    // AntiPattern MUST be ranked #1 in critical class!
    assert_eq!(pack_fwd.selected_rows.len(), 3); // anti-1, proc-1, sem-1
    assert_eq!(pack_fwd.selected_rows[0].memory_id, "mem:anti-1");
    assert_eq!(pack_fwd.score_ledger.len(), 5);

    // Verify OmittedRedundant and OmittedQuota both appear in ledger + priced ExpansionHandles!
    assert!(pack_fwd.score_ledger.iter().any(|e| {
        e.memory_id == "mem:sem-dup"
            && matches!(e.decision, SelectionDecision::OmittedRedundant { .. })
    }));
    assert!(pack_fwd.score_ledger.iter().any(|e| {
        e.memory_id == "mem:sem-quota-2"
            && matches!(e.decision, SelectionDecision::OmittedQuota { .. })
    }));
    assert_eq!(pack_fwd.compression_receipt.expansion_handles.len(), 2);
    assert_eq!(
        pack_fwd.compression_receipt.stop_reason,
        CompressionStopReason::TargetBudget
    );
    assert!(
        pack_fwd
            .compression_receipt
            .critical_preservation
            .is_lossless()
    );
    pack_fwd.compression_receipt.validate()?;

    // Durable FSS-109 FSSPCK01 v1 wire roundtrip + 4 fault refusals!
    let wire = pack_fwd.to_wire_bytes()?;
    assert_eq!(&wire[..8], &CONTEXT_PACK_MAGIC);
    let decoded = DeterministicContextPack::from_wire_bytes(&wire)?;
    assert_eq!(decoded, pack_fwd);

    let mut bad_magic = wire.clone();
    bad_magic[0] = b'!';
    assert!(matches!(
        DeterministicContextPack::from_wire_bytes(&bad_magic),
        Err(MemoryError::Durable(DurableError::BadMagic { .. }))
    ));
    let mut bad_ver = wire.clone();
    bad_ver[11] = 55;
    assert!(matches!(
        DeterministicContextPack::from_wire_bytes(&bad_ver),
        Err(MemoryError::Durable(DurableError::UnknownVersion {
            actual: 55,
            ..
        }))
    ));
    let mut tampered = wire.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert!(matches!(
        DeterministicContextPack::from_wire_bytes(&tampered),
        Err(MemoryError::Durable(DurableError::ChecksumMismatch { .. }))
    ));
    assert!(matches!(
        DeterministicContextPack::from_wire_bytes(&wire[..18]),
        Err(MemoryError::Durable(DurableError::Truncated { .. }))
    ));

    emit_jsonl(&JsonlRecord {
        test_name: "fss_174_byte_stable_pack_hash_score_ledger_quotas_redundancy_and_compression_receipt",
        step_id: "determinism_quotas_redundancy_and_codec",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &anchor.state_root.to_text(),
        output_digest: &pack_fwd.pack_hash.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified order-invariant pack_hash, decomposed 5-component score ledger, redundancy & quota pruning with priced ExpansionHandles, validated SemanticCompressionReceipt, and FSSPCK01 v1 wire fault refusals",
    })?;
    Ok(())
}

#[test]
fn fss_174_strict_prefiltered_noninterference_across_hidden_cross_site_and_private_rows()
-> TestResult {
    let t0 = Instant::now();
    let anchor = make_anchor(40);
    let trauma = TraumaGuardLedger::new(TraumaGuardPolicy::default())?;
    let mut base_store = OperationalMemoryStore::new(anchor.clone())?;

    let visible = make_row(
        "mem:vis-1",
        "site:home-north",
        MemoryLevel::Semantic,
        MemoryKind::EvidenceLinkedLesson,
        "West gate infrared beam reflects off wet asphalt during heavy rain.",
        8_000,
        7_000,
        MemoryPrivacyClass::RestrictedZone,
        "cap:memory:read",
        &anchor,
    )?;
    base_store.insert_row(visible, false)?;

    let access = make_access(&anchor);
    let req = ContextPackRequest {
        pack_id: "pack-nonint-001".to_owned(),
        view_id: "AVIEW-002".to_owned(),
        task_focus: "west gate rain reflection".to_owned(),
        zone_id: Some("zone:west-gate".to_owned()),
        device_generation: None,
        model_generation: None,
        firmware_generation: None,
        budgets: ContextPackBudgets::default(),
        quotas: ContextPackQuotas::default(),
    };
    let baseline = build_deterministic_context_pack(&base_store, &trauma, &access, &req)?;

    // Add hidden cross-site, OwnerPrivate, and unauthorized-capability cautionary AntiPatterns!
    let mut augmented = base_store;
    augmented.insert_row(
        make_row(
            "mem:hidden-site-anti",
            "site:other-home",
            MemoryLevel::Procedural,
            MemoryKind::AntiPattern,
            "West gate rain reflection hidden cross-site anti-pattern.",
            10_000,
            10_000,
            MemoryPrivacyClass::PublicSite,
            "cap:memory:read",
            &anchor,
        )?,
        false,
    )?;
    augmented.insert_row(
        make_row(
            "mem:hidden-owner-anti",
            "site:home-north",
            MemoryLevel::Procedural,
            MemoryKind::AntiPattern,
            "West gate rain reflection owner-private secret schedule.",
            10_000,
            10_000,
            MemoryPrivacyClass::OwnerPrivate,
            "cap:memory:read",
            &anchor,
        )?,
        false,
    )?;
    augmented.insert_row(
        make_row(
            "mem:hidden-cap-anti",
            "site:home-north",
            MemoryLevel::Procedural,
            MemoryKind::AntiPattern,
            "West gate rain reflection admin-only memory.",
            10_000,
            10_000,
            MemoryPrivacyClass::PublicSite,
            "cap:memory:admin",
            &anchor,
        )?,
        false,
    )?;

    let after = build_deterministic_context_pack(&augmented, &trauma, &access, &req)?;
    assert_eq!(after, baseline);
    assert_eq!(after.pack_hash, baseline.pack_hash);
    assert_eq!(after.work_units_used, baseline.work_units_used);
    assert_eq!(after.compression_receipt, baseline.compression_receipt);

    emit_jsonl(&JsonlRecord {
        test_name: "fss_174_strict_prefiltered_noninterference_across_hidden_cross_site_and_private_rows",
        step_id: "prefiltered_pack_noninterference",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &baseline.pack_hash.to_text(),
        output_digest: &after.pack_hash.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified bit-identical pack_hash, score_ledger, work_units_used, and SemanticCompressionReceipt after inserting 3 hidden/cross-site/OwnerPrivate/admin AntiPatterns",
    })?;
    Ok(())
}

#[test]
fn fss_174_critical_safety_never_silently_dropped_plus_budget_stale_revoked_cancel_refusals()
-> TestResult {
    let t0 = Instant::now();
    let anchor = make_anchor(50);
    let trauma = TraumaGuardLedger::new(TraumaGuardPolicy::default())?;
    let mut store = OperationalMemoryStore::new(anchor.clone())?;

    store.insert_row(
        make_row(
            "mem:critical-warning",
            "site:home-north",
            MemoryLevel::Procedural,
            MemoryKind::AntiPattern,
            "AVOID silencing west gate dusk alerts; real intrusion confirmed at dusk.",
            9_500,
            9_500,
            MemoryPrivacyClass::RestrictedZone,
            "cap:memory:read",
            &anchor,
        )?,
        false,
    )?;
    store.insert_row(
        make_row(
            "mem:opt-1",
            "site:home-north",
            MemoryLevel::Episodic,
            MemoryKind::EvidenceLinkedLesson,
            "Optional historical episode detailing normal delivery truck timing.",
            7_000,
            6_000,
            MemoryPrivacyClass::RestrictedZone,
            "cap:memory:read",
            &anchor,
        )?,
        false,
    )?;

    let access = make_access(&anchor);

    // 1. Tight token budget that cannot fit the critical AntiPattern MUST fail closed instead of
    //    silently dropping the safety warning!
    let tiny_req = ContextPackRequest {
        pack_id: "pack-tiny-001".to_owned(),
        view_id: "AVIEW-001".to_owned(),
        task_focus: "west gate dusk".to_owned(),
        zone_id: Some("zone:west-gate".to_owned()),
        device_generation: None,
        model_generation: None,
        firmware_generation: None,
        budgets: ContextPackBudgets {
            max_tokens: 10, // too small for critical AntiPattern!
            max_bytes: 40,
            max_items: 4,
            max_work_units: 64,
        },
        quotas: ContextPackQuotas::default(),
    };
    assert!(matches!(
        build_deterministic_context_pack(&store, &trauma, &access, &tiny_req),
        Err(MemoryError::BudgetExceeded {
            bound: "critical_safety_preservation_budget",
            ..
        })
    ));

    // 2. Budget large enough for critical warning but too tight for optional episode keeps critical
    //    warning losslessly AND emits OmittedBudget + HardBudget + priced ExpansionHandle for optional!
    let tight_opt_req = ContextPackRequest {
        budgets: ContextPackBudgets {
            max_tokens: 55,
            max_bytes: 220,
            max_items: 4,
            max_work_units: 64,
        },
        ..tiny_req
    };
    let tight_pack = build_deterministic_context_pack(&store, &trauma, &access, &tight_opt_req)?;
    assert_eq!(tight_pack.selected_rows.len(), 1);
    assert_eq!(
        tight_pack.selected_rows[0].memory_id,
        "mem:critical-warning"
    );
    assert_eq!(
        tight_pack.compression_receipt.stop_reason,
        CompressionStopReason::HardBudget
    );
    assert!(
        tight_pack
            .compression_receipt
            .critical_preservation
            .is_lossless()
    );
    assert_eq!(tight_pack.compression_receipt.expansion_handles.len(), 1);
    tight_pack.compression_receipt.validate()?;

    // 3. Stale epoch, revoked authority, and cancellation fail closed!
    let mut stale_access = access.clone();
    stale_access.expected_policy_epoch = 99;
    assert!(matches!(
        build_deterministic_context_pack(&store, &trauma, &stale_access, &tight_opt_req),
        Err(MemoryError::StaleAnchor(_))
    ));
    let mut rev_access = access.clone();
    rev_access.authority_active = false;
    assert!(matches!(
        build_deterministic_context_pack(&store, &trauma, &rev_access, &tight_opt_req),
        Err(MemoryError::AuthorityRefused(_))
    ));
    let mut cancel_access = access;
    cancel_access.cancelled = true;
    assert_eq!(
        build_deterministic_context_pack(&store, &trauma, &cancel_access, &tight_opt_req),
        Err(MemoryError::Cancelled)
    );

    emit_jsonl(&JsonlRecord {
        test_name: "fss_174_critical_safety_never_silently_dropped_plus_budget_stale_revoked_cancel_refusals",
        step_id: "critical_preservation_and_refusals",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &anchor.state_root.to_text(),
        output_digest: &tight_pack.pack_hash.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified fail-closed refusal when budget cannot hold critical AntiPattern, lossless critical retention with HardBudget+ExpansionHandle for optional row, and stale/revoked/cancel refusals",
    })?;
    Ok(())
}
