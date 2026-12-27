#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T11` Island 3: `AgentStoreIndex` 12,000-root scale, `< 10 ms` p95 cursor pagination,
//! zero dropped terminal/contradiction/obligation transitions, and 1-byte index corruption
//! checksum-mismatch -> deterministic rebuild verification.

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{ContentDigest, EffectState, ObligationState, TimestampNs};
use fss_ledger::IncompleteTailPolicy;
use fss_pack::DurabilityMode;
use fss_projection_store::ProjectionError;
use fss_projection_store::agent_index::{
    AgentStoreIndex, AgentStoreIndexConfig, CaseLifecycle, EffectJournalEvent, EpochJournalConfig,
    IndexedCase, IndexedEffect, IndexedLearningProposal, IndexedObligation, IndexedSession,
    LearningProposalStatus, SessionJournalEvent, SessionLifecycle,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    root: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "fss-rc-t11-agent-idx-{label}-{}-{id}",
            std::process::id()
        ));
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct JsonlLogger {
    path: Option<PathBuf>,
}

impl JsonlLogger {
    fn open(file_name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let path = match env::var("FSS_TEST_LOG_DIR") {
            Ok(dir) if !dir.trim().is_empty() => {
                let d = PathBuf::from(dir);
                fs::create_dir_all(&d)?;
                Some(d.join(file_name))
            }
            _ => None,
        };
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        test_name: &str,
        step_id: &str,
        correlation_id: &str,
        seed: u64,
        latency_ms: u64,
        obligations_open: u64,
        input_digest: &str,
        output_digest: &str,
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u64, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let err_json = match error_code {
            Some(c) => format!("\"{c}\""),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"RC-T11\",\"test_name\":\"{test_name}\",\"step_id\":\"{step_id}\",\"correlation_id\":\"{correlation_id}\",\"plane\":\"cognition\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"outcome\":\"{outcome}\",\"error_code\":{err_json},\"detail\":\"{detail}\"}}"
        );
        if let Some(path) = &self.path {
            let mut f = OpenOptions::new().create(true).append(true).open(path)?;
            writeln!(f, "{line}")?;
        }
        Ok(())
    }
}

fn make_learning(id: u64, ts: i128) -> IndexedLearningProposal {
    IndexedLearningProposal {
        proposal_id: format!("learning:{id:06}"),
        root_id: format!("learning-root-{id:06}"),
        experience_id: format!("experience:{id:06}"),
        source_episode_id: format!("episode:{id:06}"),
        session_id: format!("session:{:06}", id % 64),
        mission_id: format!("mission:{:04}", id % 16),
        class_label: if id % 7 == 0 {
            "coverage_loss_finding".to_owned()
        } else if id % 5 == 0 {
            "contradiction_adjudication".to_owned()
        } else {
            "procedure_candidate".to_owned()
        },
        publication_root: ContentDigest::sha256(format!("pub-root-{id}").as_bytes()),
        experience_digest: ContentDigest::sha256(format!("exp-digest-{id}").as_bytes()),
        proposal_digest: ContentDigest::sha256(format!("prop-digest-{id}").as_bytes()),
        payload_bytes: 1_024,
        status: LearningProposalStatus::PendingReview,
        transition_receipt_digest: None,
        created_at_ns: TimestampNs(ts),
        review_after_ns: TimestampNs(ts + 86_400_000_000_000),
        expires_at_ns: TimestampNs(ts + 2_592_000_000_000_000),
        last_seq: 0,
    }
}

#[test]
fn rc_t11_agent_store_index_12k_roots_pagination_and_1byte_corruption_rebuild() -> TestResult {
    const TOTAL_ROOTS: usize = 12_000;
    const PAGE_SIZE: usize = 100;

    let logger = JsonlLogger::open("RC-T11_agent_store_index.jsonl")?;
    let dir = TempDir::new("12k-roots")?;
    let cfg = AgentStoreIndexConfig::uniform(EpochJournalConfig {
        max_epoch_bytes: 2 * 1024 * 1024,
        checkpoint_stride: 4_096,
        durability: DurabilityMode::Fsync,
        tail_policy: IncompleteTailPolicy::Reject,
    });

    // 1. Populate 12,000 learning roots (100x past legacy max_roots = 128!) plus sessions,
    //    cases, terminal transitions, and open/indeterminate obligations.
    let populate_t0 = Instant::now();
    let (mut store, _) = AgentStoreIndex::open(&dir.root, cfg)?;

    let mut session_events = Vec::with_capacity(200);
    for i in 0..100_u64 {
        let ts = 1_000_000 + i128::from(i) * 1_000;
        session_events.push(SessionJournalEvent::OpenSession(IndexedSession {
            session_id: format!("session:{i:06}"),
            mission_id: format!("mission:{:04}", i % 16),
            principal_id: "principal:operator".to_owned(),
            lifecycle: SessionLifecycle::Active,
            lease_expires_at_ns: TimestampNs(ts + 3_600_000_000_000),
            workspace_revision: 1,
            opened_at_ns: TimestampNs(ts),
            updated_at_ns: TimestampNs(ts),
            last_seq: 0,
        }));
        if i < 80 {
            session_events.push(SessionJournalEvent::TransitionSession {
                session_id: format!("session:{i:06}"),
                lifecycle: SessionLifecycle::Closed,
                updated_at_ns: TimestampNs(ts + 500),
            });
        } else {
            session_events.push(SessionJournalEvent::UpsertCase(IndexedCase {
                case_id: format!("case:{i:06}"),
                session_id: format!("session:{i:06}"),
                mission_id: format!("mission:{:04}", i % 16),
                lifecycle: CaseLifecycle::Open,
                hypothesis_count: 2,
                updated_at_ns: TimestampNs(ts + 200),
                last_seq: 0,
            }));
        }
    }
    store.append_session_events_batch(&session_events)?;

    let mut effect_events = Vec::with_capacity(40);
    for i in 0..20_u64 {
        let ts = 2_000_000 + i128::from(i) * 1_000;
        let op = format!("op:rc17:{i:04}");
        let ob = format!("ob:rc17:{i:04}");
        let (eff_st, ob_st) = if i < 12 {
            (EffectState::Verified, ObligationState::Verified)
        } else {
            (EffectState::Indeterminate, ObligationState::Indeterminate)
        };
        effect_events.push(EffectJournalEvent::UpsertEffect(IndexedEffect {
            operation_id: op.clone(),
            effect_class: "alert.notify".to_owned(),
            state: eff_st,
            receipt_digest: ContentDigest::sha256(op.as_bytes()),
            updated_at_ns: TimestampNs(ts),
            last_seq: 0,
        }));
        effect_events.push(EffectJournalEvent::UpsertObligation(IndexedObligation {
            obligation_id: ob.clone(),
            operation_id: op,
            state: ob_st,
            proof_digest: (ob_st == ObligationState::Verified)
                .then(|| ContentDigest::sha256(ob.as_bytes())),
            updated_at_ns: TimestampNs(ts),
            last_seq: 0,
        }));
    }
    store.append_effect_events_batch(&effect_events)?;

    // Batch-insert 12,000 roots in chunks of 2,000.
    for chunk_idx in 0..(TOTAL_ROOTS / 2_000) {
        let base = (chunk_idx * 2_000) as u64;
        let batch: Vec<_> = (0..2_000_u64)
            .map(|k| make_learning(base + k, 10_000_000 + i128::from(base + k) * 100))
            .collect();
        store.record_learning_proposals_batch(&batch)?;
    }

    // Apply explicit terminal transitions on specific roots (must never be dropped!).
    store.transition_learning_status(
        "learning:000000",
        LearningProposalStatus::Promoted,
        ContentDigest::sha256(b"auth-promote-first"),
    )?;
    store.transition_learning_status(
        "learning:006000",
        LearningProposalStatus::Rejected,
        ContentDigest::sha256(b"auth-reject-mid"),
    )?;
    store.transition_learning_status(
        "learning:011999",
        LearningProposalStatus::Promoted,
        ContentDigest::sha256(b"auth-promote-last"),
    )?;
    store.checkpoint_all()?;

    let expected_digest = store.state_digest();
    let expected_summary = store.orient_summary(TimestampNs(20_000_000), 16);
    assert_eq!(expected_summary.learning.total_captured, TOTAL_ROOTS as u64);
    assert_eq!(expected_summary.effects.open_obligations, 8);
    assert_eq!(expected_summary.effects.indeterminate_effects, 8);
    assert_eq!(expected_summary.sessions.active_sessions, 20);
    assert_eq!(expected_summary.sessions.active_cases, 20);
    let populate_ms = populate_t0.elapsed().as_millis() as u64;
    drop(store);

    // 2. Cold reopen from verified checkpoint & paginate ALL 12,000 roots with strict < 10 ms p95!
    let (reopened, _) = AgentStoreIndex::open(&dir.root, cfg)?;
    assert_eq!(reopened.state_digest(), expected_digest);

    let mut seen = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut page_latencies_us: Vec<u64> = Vec::with_capacity(125);
    let mut promoted_seen = 0_usize;
    let mut rejected_seen = 0_usize;
    let mut coverage_loss_seen = 0_usize;
    let mut contradiction_seen = 0_usize;

    loop {
        let p0 = Instant::now();
        let page = reopened.list_learning_page(cursor.as_deref(), PAGE_SIZE);
        let elapsed_us = u64::try_from(p0.elapsed().as_micros()).unwrap_or(u64::MAX);
        page_latencies_us.push(elapsed_us);

        for item in &page.entries {
            assert!(
                seen.insert(item.proposal_id.clone()),
                "duplicate proposal_id in pagination: {}",
                item.proposal_id
            );
            match item.status {
                LearningProposalStatus::Promoted => promoted_seen += 1,
                LearningProposalStatus::Rejected => rejected_seen += 1,
                LearningProposalStatus::PendingReview => {}
            }
            if item.class_label == "coverage_loss_finding" {
                coverage_loss_seen += 1;
            }
            if item.class_label == "contradiction_adjudication" {
                contradiction_seen += 1;
            }
        }
        if !page.has_more {
            break;
        }
        cursor = page.next_cursor;
        assert!(cursor.is_some(), "has_more=true without next_cursor");
    }

    assert_eq!(
        seen.len(),
        TOTAL_ROOTS,
        "must visit all 12,000 roots with zero drops"
    );
    assert_eq!(
        promoted_seen, 2,
        "must retain both Promoted terminal transitions"
    );
    assert_eq!(rejected_seen, 1, "must retain Rejected terminal transition");
    assert!(coverage_loss_seen > 1_500 && contradiction_seen > 1_500);

    page_latencies_us.sort_unstable();
    let p95_idx = ((page_latencies_us.len() * 95) / 100).min(page_latencies_us.len() - 1);
    let p95_us = page_latencies_us[p95_idx];
    assert!(
        p95_us < 10_000,
        "12,000-root cursor pagination p95 exceeded 10 ms budget: {p95_us} us"
    );

    logger.emit(
        "rc_t11_agent_store_index_12k_roots_pagination_and_1byte_corruption_rebuild",
        "paginate_12000_roots_under_10ms_p95",
        "corr:rc-t11:agent-idx:paginate",
        12000,
        p95_us / 1_000,
        expected_summary.effects.open_obligations,
        &expected_digest.to_string(),
        &reopened.state_digest().to_string(),
        "pass",
        None,
        &format!(
            "roots={TOTAL_ROOTS} pages={} p95_us={p95_us} populate_ms={populate_ms}",
            page_latencies_us.len()
        ),
    )?;
    drop(reopened);

    // 3. Corrupt EXACTLY 1 BYTE in the learning index checkpoint `.fsac` file on disk!
    //    Assert strict open fails closed on SHA-256 checksum mismatch, and
    //    `open_with_corrupt_index_rebuild` deterministically rebuilds the bit-identical digest!
    let ckpt_dir = dir.root.join("agent/publications/journal/checkpoints");
    let mut ckpt_files: Vec<PathBuf> = fs::read_dir(&ckpt_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("fsac"))
        .collect();
    ckpt_files.sort();
    let target_ckpt = ckpt_files
        .last()
        .ok_or("expected persisted .fsac checkpoint file")?
        .clone();

    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&target_ckpt)?;
        f.seek(SeekFrom::Start(24))?;
        let mut byte = [0_u8; 1];
        f.read_exact(&mut byte)?;
        byte[0] ^= 0x01;
        f.seek(SeekFrom::Start(24))?;
        f.write_all(&byte)?;
    }

    let strict_err = AgentStoreIndex::open(&dir.root, cfg);
    assert!(
        matches!(strict_err, Err(ProjectionError::CorruptDerivedStore { .. })),
        "1-byte index checkpoint corruption MUST fail closed with CorruptDerivedStore"
    );

    let rebuild_t0 = Instant::now();
    let (rebuilt, _, did_rebuild) =
        AgentStoreIndex::open_with_corrupt_index_rebuild(&dir.root, cfg)?;
    let rebuild_ms = rebuild_t0.elapsed().as_millis() as u64;
    assert!(
        did_rebuild,
        "corrupt checkpoint must trigger deterministic epoch rebuild"
    );
    assert_eq!(
        rebuilt.state_digest(),
        expected_digest,
        "rebuilt index state_digest must match pre-corruption digest bit-for-bit"
    );
    assert_eq!(
        rebuilt.orient_summary(TimestampNs(20_000_000), 16),
        expected_summary,
        "rebuilt orientation summary must preserve all 12,000 roots and open obligations"
    );
    drop(rebuilt);

    // Verify re-emitted clean checkpoint now passes strict open with ZERO rebuild needed!
    let (post_repair, _, did_rebuild_again) =
        AgentStoreIndex::open_with_corrupt_index_rebuild(&dir.root, cfg)?;
    assert!(!did_rebuild_again);
    assert_eq!(post_repair.state_digest(), expected_digest);

    logger.emit(
        "rc_t11_agent_store_index_12k_roots_pagination_and_1byte_corruption_rebuild",
        "1byte_corruption_checksum_mismatch_and_deterministic_rebuild",
        "corr:rc-t11:agent-idx:rebuild",
        12000,
        rebuild_ms,
        expected_summary.effects.open_obligations,
        &expected_digest.to_string(),
        &post_repair.state_digest().to_string(),
        "pass",
        None,
        &format!(
            "corrupted={} rebuilt=true rebuild_ms={rebuild_ms}",
            target_ckpt.display()
        ),
    )?;
    Ok(())
}
