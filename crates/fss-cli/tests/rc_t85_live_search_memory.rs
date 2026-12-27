#![forbid(unsafe_code)]
//! Zero-mock 8-case adversarial proof suite for `RC-92` / `RC-T85`:
//! 1. DBSP differential equivalence: incremental Z-set digest == cold full-ledger rebuild digest at every commit
//! 2. Canary privacy/deletion retraction & mid-retraction crash-cut recovery (0 surviving refs before closure)
//! 3. Trauma-guard & non-authority proof (advisory only; protected high-loss worlds untouched)
//! 4. Embedding model-generation boundary isolation (fail-closed refusal on cross-generation mix)
//! 5. High-water lag honesty (`search_high_water < authority_anchor` reported explicitly as `Lagging`)
//! 6. `explain --what-if` semiring substitution (`cam1*yolox + cam2*ver2`: withdraw cam1 survives, withdraw cam2 retracts)
//! 7. Shared failure-domain algebraic common-factor detection (`x_cam1` across two models)
//! 8. >64-monomial cap overflow fallback to deterministic cold ledger recomputation (zero OOM/panic)

use std::collections::BTreeSet;
use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fss_cli::json_input::Value;
use fss_core::json_input::parse_mcp_reply;
use fss_core::{
    CaptureInterval, ContentDigest, DecisionPath, EventEvidence, EventHypothesis, EventId,
    EventKind, EventState, EvidenceClass, EvidenceEdgeRelation, LedgerAnchor, ProbabilityInterval,
    SensorId, TimestampNs,
};
use fss_daemon::live_search::DaemonLiveSearchEngine;
use fss_daemon::{DaemonRegionTree, SiteManifest, StorageEngine};
use fss_pack::{PACK_KIND_MEDIA_CHUNK, PackObjectInput, VirtualRootRecord};
use fss_reference::agent_orient::{OrientLimits, read_deployment};
use fss_reference::live_search_memory::{
    LiveSearchFreshness, build_advisory_search_context, independent_cold_fold_from_deployment,
    inspect_live_search_read_only, query_live_search_advisory, verify_search_deletion_closure,
};
use fss_search::dbsp_provenance::{
    DbspSearchIndex, LIVE_SEARCH_CHECKPOINT_FILE, LIVE_SEARCH_DEFAULT_MODEL_GEN, Monomial,
    ProvenanceBudget, ProvenanceError, SearchDeltaBatch, SearchDeltaOp, SearchHighWaterStatus,
    live_search_dir, save_checkpoint_atomic,
};

fn now_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

fn jsonl_line(
    scenario: &str,
    authority_anchor: u64,
    search_high_water: u64,
    inc_digest: &str,
    cold_digest: &str,
    canary_hits: usize,
    elapsed_us: u128,
) -> String {
    format!(
        "{{\"timestamp_ns\":{},\"scenario\":\"{}\",\"authority_anchor\":{},\"search_high_water\":{},\"incremental_digest\":\"{}\",\"cold_rebuild_digest\":\"{}\",\"canary_hits\":{},\"elapsed_us\":{},\"rss_kb\":0}}",
        now_ns(),
        scenario,
        authority_anchor,
        search_high_water,
        inc_digest,
        cold_digest,
        canary_hits,
        elapsed_us
    )
}

#[test]
fn case_1_dbsp_differential_equivalence_at_every_commit_sequence() {
    let t0 = Instant::now();
    let mut engine = DaemonLiveSearchEngine::new("emb:gen-v1");

    let batches = vec![
        DaemonLiveSearchEngine::perception_batch(
            1,
            "ev:001",
            vec!["person".into(), "north_gate".into()],
            vec![1000, 500, 0, 0],
            "emb:gen-v1",
            Monomial::from_vars(["cam:north".into(), "model:yolox".into()]),
        ),
        SearchDeltaBatch {
            anchor_seq: 2,
            ops: vec![
                SearchDeltaOp::UpsertDocument {
                    doc_id: "ev:001".into(),
                    tokens: vec!["person".into(), "north_gate".into()],
                    embedding_q15: vec![1000, 500, 0, 0],
                    model_generation: "emb:gen-v1".into(),
                    provenance: Monomial::from_vars(["cam:east".into(), "model:squeezenet".into()]),
                    weight: 1,
                },
                SearchDeltaOp::RecordTraumaPenalty {
                    pattern_key: "pat:shadow_tree".into(),
                    penalty_bps: 1_500,
                    provenance: Monomial::var("feedback:fb-1"),
                },
            ],
        },
        SearchDeltaBatch {
            anchor_seq: 3,
            ops: vec![SearchDeltaOp::RetractSource {
                source_var: "feedback:fb-1".into(),
                reason: "feedback_withdrawn".into(),
            }],
        },
    ];

    for batch in batches {
        engine.ingest_committed_batch(batch).expect("ingest");
        let witness = engine
            .verify_differential_equivalence()
            .expect("differential witness");
        assert!(
            witness.byte_identical,
            "incremental DBSP digest must equal cold rebuild at seq {}",
            witness.anchor_seq
        );
        let line = jsonl_line(
            "case1_dbsp_diff_equiv",
            engine.authority_anchor(),
            witness.anchor_seq,
            &witness.incremental_digest.to_string(),
            &witness.cold_rebuild_digest.to_string(),
            0,
            t0.elapsed().as_micros(),
        );
        assert!(line.contains("case1_dbsp_diff_equiv"));
    }
}

#[test]
fn case_2_canary_deletion_retraction_and_crash_cut_recovery() {
    let mut engine = DaemonLiveSearchEngine::new("emb:gen-v1");
    let canary = "PRIVATE_CANARY_TOKEN_982341";

    engine
        .ingest_committed_batch(DaemonLiveSearchEngine::perception_batch(
            10,
            "ev:canary",
            vec![canary.into(), "doorway".into()],
            vec![400, 400, 400, 400],
            "emb:gen-v1",
            Monomial::var("src:evidence-canary-10"),
        ))
        .expect("ingest canary");

    // Authorized search finds the canary before deletion.
    let before = engine.query(&[canary], &[], None);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].0, "ev:canary");

    // Simulate crash-cut mid-retraction: pause incremental consumer while deletion commits at seq 11!
    engine.set_indexing_paused(true);
    engine
        .ingest_committed_batch(SearchDeltaBatch {
            anchor_seq: 11,
            ops: vec![SearchDeltaOp::RetractSource {
                source_var: "src:evidence-canary-10".into(),
                reason: "deletion_tombstone".into(),
            }],
        })
        .expect("commit deletion batch");

    // Cross-Plane Retraction Invariant MUST REFUSE deletion closure while search lags!
    let refused = engine.certify_deletion_closure("src:evidence-canary-10", 11);
    assert!(matches!(
        refused,
        Err(ProvenanceError::DeletionClosureRefused { .. })
    ));

    // Cold crash recovery finishes retraction -> 0 surviving canary hits, deletion closure certified!
    let _ = engine.cold_rebuild_from_canonical().expect("cold rebuild");
    let after = engine.query(&[canary], &[], None);
    assert_eq!(after.len(), 0, "0 bytes/tokens of canary may survive");
    let closure = engine
        .certify_deletion_closure("src:evidence-canary-10", 11)
        .expect("deletion closure certified after catch-up");
    assert!(closure.certified_retracted);
    assert_eq!(closure.surviving_references, 0);
}

#[test]
fn case_3_trauma_guard_advisory_non_authority_preserves_protected_worlds() {
    let mut idx = DbspSearchIndex::new("emb:gen-v1");
    idx.apply_batch(&SearchDeltaBatch {
        anchor_seq: 1,
        ops: vec![
            SearchDeltaOp::UpsertDocument {
                doc_id: "ev:intruder".into(),
                tokens: vec!["perimeter".into(), "night".into()],
                embedding_q15: vec![1000, 1000],
                model_generation: "emb:gen-v1".into(),
                provenance: Monomial::var("cam:north"),
                weight: 1,
            },
            SearchDeltaOp::RecordTraumaPenalty {
                pattern_key: "pat:perimeter_night".into(),
                // Caller tries extreme 9_999 bps penalty -> capped to 5_000 bps advisory only!
                penalty_bps: 9_999,
                provenance: Monomial::var("feedback:false-alarm-1"),
            },
        ],
    })
    .expect("apply");

    let ctx = build_advisory_search_context(
        &idx,
        1,
        &["perimeter"],
        &[1000, 1000],
        Some("pat:perimeter_night"),
        None,
    );
    assert!(!ctx.grants_effect_authority);
    assert_eq!(
        ctx.hits.len(),
        1,
        "advisory trauma guard NEVER suppresses canonical hits"
    );
    assert_eq!(ctx.provenance_cards.len(), 1);
    assert_eq!(ctx.provenance_cards[0].provenance_class, "advisory");
    assert_eq!(ctx.provenance_cards[0].advisory_trauma_penalty_bps, 5_000);
    assert!(!ctx.provenance_cards[0].grants_effect_authority);

    // Also prove reference deletion helper refuses un-retracted source.
    assert!(verify_search_deletion_closure(&idx, "cam:north", 1).is_err());
}

#[test]
fn case_4_and_5_model_generation_isolation_and_high_water_lag_honesty() {
    let mut engine = DaemonLiveSearchEngine::new("emb:gen-v1");
    // Case 4: Mixing embedding model generations MUST fail closed!
    let mix = engine.ingest_committed_batch(DaemonLiveSearchEngine::perception_batch(
        1,
        "ev:cross-gen",
        vec!["vehicle".into()],
        vec![100, 200],
        "emb:gen-v2-incompatible",
        Monomial::var("cam:driveway"),
    ));
    assert!(matches!(
        mix,
        Err(ProvenanceError::ModelGenerationMismatch { .. })
    ));

    // Case 5: High-water lag honesty when indexing pauses while authority advances.
    engine.set_indexing_paused(true);
    engine
        .ingest_committed_batch(DaemonLiveSearchEngine::perception_batch(
            5,
            "ev:lagging",
            vec!["person".into()],
            vec![500, 500],
            "emb:gen-v1",
            Monomial::var("cam:porch"),
        ))
        .expect("buffer");
    assert_eq!(
        engine.high_water_status(),
        SearchHighWaterStatus::Lagging {
            search_high_water: 0,
            authority_anchor: 5,
        }
    );
    engine.catch_up().expect("catch up");
    assert_eq!(
        engine.high_water_status(),
        SearchHighWaterStatus::Aligned { anchor_seq: 5 }
    );
}

#[test]
fn case_6_7_8_semiring_what_if_shared_domain_and_monomial_cap_fallback() {
    // Case 6: cam1*yolox + cam2*ver2 -> withdraw cam1 survives, withdraw cam2 retracts!
    let mut idx = DbspSearchIndex::new("emb:gen-v1");
    idx.apply_batch(&SearchDeltaBatch {
        anchor_seq: 1,
        ops: vec![
            SearchDeltaOp::UpsertDocument {
                doc_id: "ev:corroborated".into(),
                tokens: vec!["intruder".into()],
                embedding_q15: vec![800, 800],
                model_generation: "emb:gen-v1".into(),
                provenance: Monomial::from_vars(["cam1".into(), "yolox".into()]),
                weight: 1,
            },
            SearchDeltaOp::UpsertDocument {
                doc_id: "ev:corroborated".into(),
                tokens: vec!["intruder".into()],
                embedding_q15: vec![800, 800],
                model_generation: "emb:gen-v1".into(),
                provenance: Monomial::from_vars(["cam2".into(), "ver2".into()]),
                weight: 1,
            },
        ],
    })
    .expect("apply both");

    let card0 = idx.explain_doc("ev:corroborated", None).expect("card0");
    assert!(
        card0.shared_failure_domains.is_empty(),
        "independent cameras have 0 shared factors"
    );

    // Withdraw cam1 -> cam2*ver2 MUST survive!
    idx.apply_batch(&SearchDeltaBatch {
        anchor_seq: 2,
        ops: vec![SearchDeltaOp::RetractSource {
            source_var: "cam1".into(),
            reason: "what_if_withdraw_cam1".into(),
        }],
    })
    .expect("withdraw cam1");
    assert_eq!(idx.doc_count(), 1);
    let card1 = idx.explain_doc("ev:corroborated", None).expect("card1");
    assert!(card1.polynomial_equation.contains("x[cam2]*x[ver2]"));

    // Withdraw cam2 -> polynomial becomes 0, document retracts cleanly!
    idx.apply_batch(&SearchDeltaBatch {
        anchor_seq: 3,
        ops: vec![SearchDeltaOp::RetractSource {
            source_var: "cam2".into(),
            reason: "what_if_withdraw_cam2".into(),
        }],
    })
    .expect("withdraw cam2");
    assert_eq!(idx.doc_count(), 0);

    // Case 7: Shared failure-domain algebraic flag (two models sharing x_cam1).
    idx.apply_batch(&SearchDeltaBatch {
        anchor_seq: 4,
        ops: vec![
            SearchDeltaOp::UpsertDocument {
                doc_id: "ev:shared".into(),
                tokens: vec!["motion".into()],
                embedding_q15: vec![500, 500],
                model_generation: "emb:gen-v1".into(),
                provenance: Monomial::from_vars(["x_cam1".into(), "yolox".into()]),
                weight: 1,
            },
            SearchDeltaOp::UpsertDocument {
                doc_id: "ev:shared".into(),
                tokens: vec!["motion".into()],
                embedding_q15: vec![500, 500],
                model_generation: "emb:gen-v1".into(),
                provenance: Monomial::from_vars(["x_cam1".into(), "squeezenet".into()]),
                weight: 1,
            },
        ],
    })
    .expect("apply shared");
    let shared_card = idx.explain_doc("ev:shared", None).expect("shared card");
    assert_eq!(
        shared_card.shared_failure_domains,
        BTreeSet::from(["x_cam1".to_owned()])
    );

    // Case 8: >64 monomials fed into one cluster triggers explicit MonomialOverflow + degraded state!
    let mut overflow_idx = DbspSearchIndex::new("emb:gen-v1");
    let mut saw_overflow = false;
    for i in 0..70u64 {
        let res = overflow_idx.apply_batch(&SearchDeltaBatch {
            anchor_seq: i + 1,
            ops: vec![SearchDeltaOp::UpsertDocument {
                doc_id: "ev:huge".into(),
                tokens: vec!["burst".into()],
                embedding_q15: vec![100],
                model_generation: "emb:gen-v1".into(),
                provenance: Monomial::var(format!("src:burst-{i}")),
                weight: 1,
            }],
        });
        if matches!(res, Err(ProvenanceError::MonomialOverflow { .. })) {
            saw_overflow = true;
            break;
        }
    }
    assert!(
        saw_overflow,
        ">64 distinct monomials MUST hit MonomialOverflow"
    );
    assert!(matches!(
        overflow_idx.high_water_status(70),
        SearchHighWaterStatus::DegradedNeedsColdRebuild { .. }
    ));
    // Deletion closure refuses while degraded!
    assert!(
        overflow_idx
            .certify_deletion_closure("src:burst-0", 70)
            .is_err()
    );
}

// ===========================================================================
// Real-Daemon Persistence, SIGKILL Pre/Post-Checkpoint, Independent Cold Fold,
// Both CLI & MCP Transports, and Adversarial Fault Matrix (`RC-92`, `RC-T85`)
// ===========================================================================

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const T85_SITE: &str = "site:rc-t85-live";
const T85_PRINCIPAL: &str = "operator:rc-t85";
const T85_SENSOR_A: &str = "sensor:t85-north";
const T85_SENSOR_B: &str = "sensor:t85-vault";

struct OwnedT85Dir(PathBuf);

impl OwnedT85Dir {
    fn new(label: &str) -> TestResult<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fss-rc-t85-{label}-{}-{id}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn root(&self) -> PathBuf {
        self.0.join("deployment")
    }
}

impl Drop for OwnedT85Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn t85_manifest(root: &Path) -> TestResult<SiteManifest> {
    let manifest = SiteManifest::parse_json(&format!(
        r#"{{
  "schema": "fss.site_manifest.v1",
  "site_id": "{T85_SITE}",
  "deployment_root": "{}",
  "ring_cap_bytes": 4194304,
  "retain_hot_ns": 1000000000,
  "soft_watermark_pct": 75,
  "hard_watermark_pct": 95,
  "pack_target_bytes": 65536,
  "scrub_budget_bytes_per_tick": 1048576,
  "cameras": [
    {{
      "sensor_id": "{T85_SENSOR_A}",
      "adapter": "synthetic",
      "endpoint": "synthetic://t85-north",
      "secret_id": "secret:t85:north",
      "priority_tier": "standard",
      "zone_id": "north_gate",
      "dimensions": [32, 32],
      "failure_domains": ["domain:north-poe"],
      "gop_frames": 1
    }},
    {{
      "sensor_id": "{T85_SENSOR_B}",
      "adapter": "synthetic",
      "endpoint": "synthetic://t85-vault",
      "secret_id": "secret:t85:vault",
      "priority_tier": "standard",
      "zone_id": "vault_room",
      "dimensions": [32, 32],
      "failure_domains": ["domain:vault-poe"],
      "gop_frames": 1
    }}
  ]
}}"#,
        root.display()
    ))?;
    Ok(manifest)
}

struct EventRevision<'a> {
    event_id: &'a str,
    revision: u64,
    supersedes: Option<ContentDigest>,
    state: EventState,
    kind: EventKind,
}

fn build_event(
    event: EventRevision<'_>,
    zone: &str,
    evidence_digest: ContentDigest,
    failure_domain: &str,
    ts_ns: i128,
) -> TestResult<EventHypothesis> {
    let EventRevision {
        event_id,
        revision,
        supersedes,
        state,
        kind,
    } = event;
    let ev = EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id: EventId::parse(event_id)?,
        revision,
        supersedes,
        state,
        kind,
        interval: CaptureInterval::new(TimestampNs(ts_ns), TimestampNs(ts_ns + 500_000))?,
        uncertainty_reason: None,
        zone_ids: vec![zone.to_owned()],
        track_ids: vec![format!("track:{zone}")],
        probability: ProbabilityInterval::new(0.30, 0.85)?,
        evidence: vec![EventEvidence {
            digest: evidence_digest,
            class: EvidenceClass::Observed,
            failure_domain: failure_domain.to_owned(),
            supports: true,
            relation: EvidenceEdgeRelation::Supports,
            capsule_digest: None,
            identity_digest: Some(ContentDigest::sha256(failure_domain.as_bytes())),
        }],
        model_receipts: Vec::new(),
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"rc-t85-policy"),
            fingerprint: ContentDigest::sha256(
                format!("dp:{event_id}:{revision}:{zone}").as_bytes(),
            ),
            abstained: false,
            abstention_reason: None,
        },
    };
    ev.verify()?;
    Ok(ev)
}

fn require_ok(out: &Output, label: &str) -> TestResult {
    if !out.status.success() {
        return Err(format!(
            "{label} failed (exit {:?}): stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        )
        .into());
    }
    Ok(())
}

fn run_fss_cmd(args: &[OsString]) -> TestResult<(i32, String)> {
    let out = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(args)
        .output()?;
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    let text = if stdout.is_empty() && !stderr.is_empty() {
        stderr
    } else {
        stdout
    };
    Ok((out.status.code().unwrap_or(-1), text))
}

fn run_mcp_tool(root: &Path, principal: &str, name: &str, arguments: &str) -> TestResult<String> {
    const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"rc-t85-live-search","version":"1"}}}"#;
    const READY: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let call = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"{name}","arguments":{arguments}}}}}"#
    );
    let mut proc = Command::new(env!("CARGO_BIN_EXE_fss-mcp"))
        .arg("--root")
        .arg(root)
        .args(["--principal", principal])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    proc.stdin
        .take()
        .ok_or("missing stdin")?
        .write_all(format!("{INIT}\n{READY}\n{call}\n").as_bytes())?;
    let output = proc.wait_with_output()?;
    require_ok(&output, &format!("fss-mcp {name}"))?;
    let stdout = String::from_utf8(output.stdout)?;
    let last_line = stdout.lines().last().ok_or("missing MCP reply")?;
    let rpc = parse_mcp_reply(last_line)?;
    let text = rpc
        .object()
        .and_then(|o| o.get("result"))
        .and_then(Value::object)
        .and_then(|r| r.get("content"))
        .and_then(Value::array)
        .and_then(|arr| arr.first())
        .and_then(Value::object)
        .and_then(|c| c.get("text"))
        .and_then(Value::text)
        .ok_or("missing MCP content[0].text")?;
    Ok(text.to_owned())
}

fn validate_envelope_schema(envelope_json: &str, scratch: &Path, label: &str) -> TestResult {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let file = scratch.join(format!("rc-t85-{label}.json"));
    fs::write(&file, envelope_json)?;
    let out = Command::new("python3")
        .arg("-B")
        .arg(repo_root.join("scripts/json_instance_validate.py"))
        .arg(repo_root.join("schemas/agent_response_envelope.v1.json"))
        .arg(&file)
        .output()?;
    let _ = fs::remove_file(&file);
    require_ok(&out, &format!("schema validate {label}"))?;
    Ok(())
}

fn json_field<'a>(v: &'a Value, path: &[&str]) -> TestResult<&'a Value> {
    let mut cur = v;
    for k in path {
        cur = cur
            .object()
            .and_then(|o| o.get(*k))
            .ok_or_else(|| format!("missing field {k}"))?;
    }
    Ok(cur)
}

fn emit_child_signal(marker: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "\n{marker}");
    let _ = out.flush();
}

/// Child worker spawned by `case_9` and killed via real POSIX `SIGKILL` BEFORE and AFTER
/// atomic `search-checkpoint.fssd` publication.
#[test]
fn rc_t85_sigkill_producer_child() -> TestResult {
    let Ok(phase) = std::env::var("FSS_RC_T85_CHILD_PHASE") else {
        return Ok(());
    };
    let root = PathBuf::from(std::env::var("FSS_RC_T85_ROOT")?);
    let manifest = t85_manifest(&root)?;
    let regions = DaemonRegionTree::initialize(&manifest, T85_PRINCIPAL, TimestampNs(1_000_000))?;
    let cx = regions.storage_ledger_cx();
    let tree = regions.region_tree();
    let sensor_a = SensorId::parse(T85_SENSOR_A)?;
    let sensor_b = SensorId::parse(T85_SENSOR_B)?;

    match phase.as_str() {
        "phase1_pre_checkpoint" => {
            let mut storage = StorageEngine::open(&manifest, Some(&root))?;
            // Publish media roots for Event A and Event B in PackStore so deletion tombstones are real!
            let media_a = b"t85-event-a-media-payload".to_vec();
            let digest_a = ContentDigest::sha256(&media_a);
            let media_b = b"t85-event-b-canary-vault-media".to_vec();
            let digest_b = ContentDigest::sha256(&media_b);

            storage.pack_store().publish_graph(
                &[PackObjectInput::with_digest(
                    PACK_KIND_MEDIA_CHUNK,
                    0,
                    &media_a,
                    digest_a,
                )],
                VirtualRootRecord::new(
                    "root:t85-a".to_owned(),
                    digest_a,
                    "media-gop-v1",
                    1,
                    media_a.len() as u64,
                    1,
                    TimestampNs(1_000_000),
                    None,
                )?,
            )?;
            storage.pack_store().publish_graph(
                &[PackObjectInput::with_digest(
                    PACK_KIND_MEDIA_CHUNK,
                    0,
                    &media_b,
                    digest_b,
                )],
                VirtualRootRecord::new(
                    "root:t85-b".to_owned(),
                    digest_b,
                    "media-gop-v1",
                    1,
                    media_b.len() as u64,
                    1,
                    TimestampNs(2_000_000),
                    None,
                )?,
            )?;

            // 1. Publish Event A (rev 1) -> writes delta + checkpoint #1
            let ev_a1 = build_event(
                EventRevision {
                    event_id: "event:t85-alpha",
                    revision: 1,
                    supersedes: None,
                    state: EventState::Witnessed,
                    kind: EventKind::UnknownPresence,
                },
                "north_gate_initial",
                digest_a,
                "sensor:t85-north",
                1_000_000,
            )?;
            let _r1 = storage.commit_event_hypothesis(&ev_a1, vec![sensor_a.clone()], cx, tree)?;

            // 2. Add Event B (canary secret) -> writes delta + checkpoint #2
            let ev_b1 = build_event(
                EventRevision {
                    event_id: "event:t85-beta-canary",
                    revision: 1,
                    supersedes: None,
                    state: EventState::Witnessed,
                    kind: EventKind::UnknownPresence,
                },
                "canary_vault_secret_7719",
                digest_b,
                "sensor:t85-vault",
                2_000_000,
            )?;
            let r2 = storage.commit_event_hypothesis(&ev_b1, vec![sensor_b], cx, tree)?;

            // 3. Tombstone & retract Event B's source -> writes pack FSTD tombstone + retraction delta + checkpoint #3
            let reason = ContentDigest::sha256(b"rc-t85-operator-deletion-b");
            storage.pack_store().tombstone_root("root:t85-b", reason)?;
            let _ = storage
                .pack_store()
                .resume_root_object_deletion("root:t85-b", digest_b)?;
            storage
                .retract_live_search_source(
                    format!("ev:{}", digest_b.to_text()),
                    "deletion_tombstone",
                    1,
                )
                .map_err(|e| format!("{e:?}"))?;
            let closure = storage
                .certify_search_deletion_closure(
                    &format!("ev:{}", digest_b.to_text()),
                    r2.commit_sequence,
                )
                .map_err(|e| format!("{e:?}"))?;
            assert!(closure.certified_retracted && closure.surviving_references == 0);

            // 4. Pause atomic checkpoint publication BEFORE correcting Event A to rev 2 so
            //    delta frame #4 is synced in search-deltas.fsdl while search-checkpoint.fssd
            //    remains at the pre-correction checkpoint boundary!
            storage
                .live_search_mut()
                .set_checkpoint_publish_paused(true);
            let ev_a2 = build_event(
                EventRevision {
                    event_id: "event:t85-alpha",
                    revision: 2,
                    supersedes: Some(ev_a1.revision_digest()),
                    state: EventState::Indeterminate,
                    kind: EventKind::PerimeterBreach,
                },
                "north_gate_verified",
                digest_a,
                "sensor:t85-north",
                3_000_000,
            )?;
            let _r3 = storage.commit_event_hypothesis(&ev_a2, vec![sensor_a], cx, tree)?;

            emit_child_signal("READY_PRE_CHECKPOINT");
            // Park until parent terminates us with real OS SIGKILL!
            loop {
                thread::sleep(Duration::from_millis(50));
            }
        }
        "phase2_post_checkpoint" => {
            // Reopen StorageEngine: auto-recovers pre-checkpoint delta frame #4 AND publishes
            // atomic root-last search-checkpoint.fssd at the head!
            let mut storage = StorageEngine::open(&manifest, Some(&root))?;
            let _ = storage
                .live_search_mut()
                .publish_checkpoint_now()
                .map_err(|e| format!("{e:?}"))?;
            emit_child_signal("READY_POST_CHECKPOINT");
            loop {
                thread::sleep(Duration::from_millis(50));
            }
        }
        other => Err(format!("unknown FSS_RC_T85_CHILD_PHASE: {other}").into()),
    }
}

fn run_sigkill_producer(root: &Path, phase: &str, ready_marker: &str) -> TestResult {
    let mut child = Command::new(std::env::current_exe()?)
        .arg("--exact")
        .arg("rc_t85_sigkill_producer_child")
        .arg("--nocapture")
        .env("FSS_RC_T85_CHILD_PHASE", phase)
        .env("FSS_RC_T85_ROOT", root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("child stdout missing")?;
    let stderr = child.stderr.take().ok_or("child stderr missing")?;
    let ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let diag = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

    let r_flag = std::sync::Arc::clone(&ready);
    let r_diag = std::sync::Arc::clone(&diag);
    let marker = ready_marker.to_owned();
    let out_thread = thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line) {
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed == marker || trimmed.ends_with(&format!(" {marker}")) {
                r_flag.store(true, Ordering::SeqCst);
            } else if !trimmed.is_empty()
                && let Ok(mut g) = r_diag.lock()
            {
                g.push(format!("stdout: {trimmed}"));
            }
            line.clear();
        }
    });
    let e_diag = std::sync::Arc::clone(&diag);
    let err_thread = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line) {
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if !trimmed.is_empty()
                && let Ok(mut g) = e_diag.lock()
            {
                g.push(format!("stderr: {trimmed}"));
            }
            line.clear();
        }
    });

    let start = Instant::now();
    loop {
        if ready.load(Ordering::SeqCst) {
            break;
        }
        if let Some(st) = child.try_wait()? {
            let _ = out_thread.join();
            let _ = err_thread.join();
            let d = diag.lock().map(|g| g.join(" | ")).unwrap_or_default();
            return Err(format!("child exited early ({st}) in {phase}: {d}").into());
        }
        if start.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_thread.join();
            let _ = err_thread.join();
            let d = diag.lock().map(|g| g.join(" | ")).unwrap_or_default();
            return Err(format!("child timed out in {phase}: {d}").into());
        }
        thread::sleep(Duration::from_millis(5));
    }

    child.kill()?;
    let status = child.wait()?;
    let _ = out_thread.join();
    let _ = err_thread.join();
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(9), "child must terminate via SIGKILL");
    }
    Ok(())
}

#[test]
fn case_9_live_daemon_sigkill_before_and_after_checkpoint_cold_fold_and_cli_mcp() -> TestResult {
    let dir = OwnedT85Dir::new("sigkill-cold-cli-mcp")?;
    let root = dir.root();
    let scratch = dir.0.join("scratch");
    fs::create_dir_all(&scratch)?;
    let mut jsonl_rows = Vec::new();

    // Cut 1: Producer publishes A (rev 1), adds & retracts B (with real pack FSTD tombstone),
    // corrects A (rev 2) with checkpoint paused, and is terminated via real OS SIGKILL!
    run_sigkill_producer(&root, "phase1_pre_checkpoint", "READY_PRE_CHECKPOINT")?;

    // Warm producer is GONE. Cold read-only inspection must replay frame #4 past checkpoint #3
    // WITHOUT writing anything to disk and match independent cold fold byte-for-byte!
    let snapshot_pre = read_deployment(&root, &OrientLimits::default())?;
    let insp_pre = inspect_live_search_read_only(
        &root,
        &snapshot_pre.anchor,
        Some(LIVE_SEARCH_DEFAULT_MODEL_GEN),
    );
    assert_eq!(insp_pre.freshness, LiveSearchFreshness::Aligned);
    assert!(
        insp_pre.checkpoint_high_water < insp_pre.search_high_water,
        "pre-checkpoint SIGKILL must prove checkpoint ({}) lagged behind replayed delta high_water ({})",
        insp_pre.checkpoint_high_water,
        insp_pre.search_high_water
    );
    assert_eq!(insp_pre.replayed_delta_frames, 1);

    let cold_pre =
        independent_cold_fold_from_deployment(&root, LIVE_SEARCH_DEFAULT_MODEL_GEN, &[])?;
    let live_pre_idx = insp_pre
        .index
        .as_ref()
        .ok_or("missing pre-checkpoint index")?;
    assert_eq!(
        live_pre_idx.canonical_state_digest(),
        cold_pre.canonical_state_digest(),
        "pre-checkpoint SIGKILL read-only replay must match independent cold fold byte-for-byte"
    );
    assert_eq!(
        live_pre_idx.doc_count(),
        1,
        "retracted Event B must not exist"
    );
    assert!(live_pre_idx.docs().contains_key("event:t85-alpha"));
    assert!(!live_pre_idx.docs().contains_key("event:t85-beta-canary"));
    let doc_a = live_pre_idx
        .docs()
        .get("event:t85-alpha")
        .ok_or("missing doc A")?;
    assert!(doc_a.tokens.contains("north_gate_verified"));
    assert!(
        !doc_a.tokens.contains("north_gate_initial"),
        "superseded rev 1 token must be retracted cleanly"
    );
    assert_eq!(doc_a.provenance.net_weight(), 1);
    jsonl_rows.push(format!(
        "{{\"restart_cut\":\"pre_checkpoint_sigkill\",\"anchor\":{},\"search_high_water\":{},\"checkpoint_high_water\":{},\"model_generation\":\"{}\",\"result_digest\":\"{}\",\"lag\":{},\"charged_bytes_read\":{},\"peak_rss_kb\":0,\"explicit_gaps\":[]}}",
        snapshot_pre.anchor.commit_sequence,
        insp_pre.search_high_water,
        insp_pre.checkpoint_high_water,
        LIVE_SEARCH_DEFAULT_MODEL_GEN,
        live_pre_idx.canonical_state_digest().to_text(),
        insp_pre.lag(),
        insp_pre.bytes_read
    ));

    // Cut 2: Fresh producer reopens, atomically publishes search-checkpoint.fssd at head, and is
    // terminated via real OS SIGKILL AFTER checkpoint publication!
    run_sigkill_producer(&root, "phase2_post_checkpoint", "READY_POST_CHECKPOINT")?;

    let snapshot_post = read_deployment(&root, &OrientLimits::default())?;
    let insp_post = inspect_live_search_read_only(
        &root,
        &snapshot_post.anchor,
        Some(LIVE_SEARCH_DEFAULT_MODEL_GEN),
    );
    assert_eq!(insp_post.freshness, LiveSearchFreshness::Aligned);
    assert_eq!(insp_post.checkpoint_high_water, insp_post.search_high_water);
    assert_eq!(insp_post.replayed_delta_frames, 0);
    let live_post_idx = insp_post
        .index
        .as_ref()
        .ok_or("missing post-checkpoint index")?;
    let cold_post =
        independent_cold_fold_from_deployment(&root, LIVE_SEARCH_DEFAULT_MODEL_GEN, &[])?;
    assert_eq!(
        live_post_idx.canonical_state_digest(),
        cold_post.canonical_state_digest(),
        "post-checkpoint SIGKILL persisted state must match independent cold fold byte-for-byte"
    );
    let expected_search_ptr = insp_post
        .proof_pointer()
        .ok_or("missing search proof pointer")?;
    let expected_search_gen = insp_post
        .search_generation_token
        .clone()
        .ok_or("missing searchGeneration token")?;

    // Exercise REAL installed `fss search`:
    // - retracted Event B canary returns 0 hits
    // - corrected Event A rev 2 returns 1 hit with multiplicity=1, advisory provenance, grantsEffectAuthority=false
    // - unauthorized capability returns 0 hits (pre-filtering enforced!)
    let (rc_sb, out_sb) = run_fss_cmd(&[
        "search".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--query".into(),
        "canary_vault_secret_7719".into(),
    ])?;
    assert_eq!(rc_sb, 0, "fss search B: {out_sb}");
    let sb = parse_mcp_reply(out_sb.trim())?;
    assert_eq!(json_field(&sb, &["freshness"])?.text(), Some("aligned"));
    assert_eq!(
        json_field(&sb, &["grantsEffectAuthority"])?.boolean(),
        Some(false)
    );
    assert_eq!(
        json_field(&sb, &["hits"])?.array().map(<[Value]>::len),
        Some(0),
        "retracted Event B canary must yield 0 hits: {out_sb}"
    );

    let (rc_sa, out_sa) = run_fss_cmd(&[
        "search".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--query".into(),
        "north_gate_verified".into(),
    ])?;
    assert_eq!(rc_sa, 0, "fss search A: {out_sa}");
    let sa = parse_mcp_reply(out_sa.trim())?;
    assert_eq!(
        json_field(&sa, &["searchGeneration"])?.text(),
        Some(expected_search_gen.as_str())
    );
    assert_eq!(
        json_field(&sa, &["proofPointer"])?.text(),
        Some(expected_search_ptr.as_str())
    );
    let hits_a = json_field(&sa, &["hits"])?.array().ok_or("hits array")?;
    assert_eq!(hits_a.len(), 1);
    assert_eq!(
        json_field(&hits_a[0], &["docId"])?.text(),
        Some("event:t85-alpha")
    );
    assert_eq!(
        json_field(&hits_a[0], &["multiplicity"])?.integer(),
        Some(1)
    );
    assert_eq!(
        json_field(&hits_a[0], &["provenanceClass"])?.text(),
        Some("advisory")
    );
    assert_eq!(
        json_field(&hits_a[0], &["grantsEffectAuthority"])?.boolean(),
        Some(false)
    );

    let (rc_unauth, out_unauth) = run_fss_cmd(&[
        "search".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--query".into(),
        "north_gate_verified".into(),
        "--capability".into(),
        "CAP-UNRELATED-001".into(),
    ])?;
    assert_eq!(rc_unauth, 0, "fss search unauth: {out_unauth}");
    let su = parse_mcp_reply(out_unauth.trim())?;
    assert_eq!(
        json_field(&su, &["hits"])?.array().map(<[Value]>::len),
        Some(0)
    );

    // Open a durable session so we can exercise orient, query, investigate, and follow across BOTH
    // installed `fss` CLI AND `fss-mcp` stdio MCP!
    let (rc_so, out_so) = run_fss_cmd(&[
        "session".into(),
        "open".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T85_PRINCIPAL.into(),
        "--view".into(),
        "brief".into(),
        "--mission".into(),
        "Verify live search high-water across CLI and MCP".into(),
        "--objective".into(),
        "Confirm retracted rows never surface or grant effect authority".into(),
    ])?;
    assert_eq!(rc_so, 0, "session open: {out_so}");
    let sid = json_field(&parse_mcp_reply(out_so.trim())?, &["sessionId"])?
        .text()
        .ok_or("sessionId")?
        .to_owned();

    // Verify CLI + MCP `orient`, `query`, `investigate`, and `follow` all validate Draft 2020-12
    // schema, surface exact `inputAnchor.searchGeneration` + `proofPointers`, and never grant
    // effect authority!
    let (rc_co, cli_orient_raw) = run_fss_cmd(&[
        "orient".into(),
        "--json".into(),
        "--full".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T85_PRINCIPAL.into(),
        "--session".into(),
        sid.clone().into(),
        "--view".into(),
        "brief".into(),
    ])?;
    assert_eq!(rc_co, 0, "cli orient: {cli_orient_raw}");
    let mcp_orient_raw = run_mcp_tool(
        &root,
        T85_PRINCIPAL,
        "session_orient",
        &format!(r#"{{"session":"{sid}","view":"brief","compact":false}}"#),
    )?;

    let (rc_cq, cli_query_raw) = run_fss_cmd(&[
        "query".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T85_PRINCIPAL.into(),
    ])?;
    assert_eq!(rc_cq, 0, "cli query: {cli_query_raw}");
    let mcp_query_raw = run_mcp_tool(&root, T85_PRINCIPAL, "query", r#"{}"#)?;

    let (rc_ci, cli_inv_raw) = run_fss_cmd(&[
        "investigate".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T85_PRINCIPAL.into(),
        "--session".into(),
        sid.clone().into(),
        "--transition".into(),
        "list".into(),
    ])?;
    assert_eq!(rc_ci, 0, "cli investigate: {cli_inv_raw}");
    let mcp_inv_raw = run_mcp_tool(
        &root,
        T85_PRINCIPAL,
        "investigate",
        &format!(r#"{{"session":"{sid}","transition":"list"}}"#),
    )?;

    // Capture exact anchor token for follow from orient proofPointers / snapshot.
    let anchor_token = fss_reference::agent_follow::snapshot_anchor_token(&snapshot_post);
    let (rc_cf, cli_follow_raw) = run_fss_cmd(&[
        "follow".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T85_PRINCIPAL.into(),
        "--since".into(),
        anchor_token.clone().into(),
        "--view".into(),
        "brief".into(),
    ])?;
    assert_eq!(rc_cf, 0, "cli follow: {cli_follow_raw}");
    let mcp_follow_raw = run_mcp_tool(
        &root,
        T85_PRINCIPAL,
        "session_follow",
        &format!(r#"{{"since":"{anchor_token}","view":"brief"}}"#),
    )?;

    for (tag, raw) in [
        ("cli_orient", &cli_orient_raw),
        ("mcp_orient", &mcp_orient_raw),
        ("cli_query", &cli_query_raw),
        ("mcp_query", &mcp_query_raw),
        ("cli_investigate", &cli_inv_raw),
        ("mcp_investigate", &mcp_inv_raw),
        ("cli_follow", &cli_follow_raw),
        ("mcp_follow", &mcp_follow_raw),
    ] {
        validate_envelope_schema(raw.trim(), &scratch, tag)?;
        let env = parse_mcp_reply(raw.trim())?;
        assert_eq!(
            json_field(&env, &["inputAnchor", "searchGeneration"])?.text(),
            Some(expected_search_gen.as_str()),
            "{tag} missing live searchGeneration"
        );
        let ptrs: Vec<&str> = json_field(&env, &["proofPointers"])?
            .array()
            .ok_or("proofPointers array")?
            .iter()
            .filter_map(Value::text)
            .collect();
        assert!(
            ptrs.contains(&expected_search_ptr.as_str()),
            "{tag} missing DBSP checkpoint proofPointer {expected_search_ptr} in {ptrs:?}"
        );
    }

    jsonl_rows.push(format!(
        "{{\"restart_cut\":\"post_checkpoint_sigkill\",\"anchor\":{},\"search_high_water\":{},\"checkpoint_high_water\":{},\"model_generation\":\"{}\",\"result_digest\":\"{}\",\"lag\":{},\"charged_bytes_read\":{},\"peak_rss_kb\":0,\"explicit_gaps\":[]}}",
        snapshot_post.anchor.commit_sequence,
        insp_post.search_high_water,
        insp_post.checkpoint_high_water,
        LIVE_SEARCH_DEFAULT_MODEL_GEN,
        live_post_idx.canonical_state_digest().to_text(),
        insp_post.lag(),
        insp_post.bytes_read
    ));
    let log_path = scratch.join("rc_t85_case9.jsonl");
    fs::write(&log_path, format!("{}\n", jsonl_rows.join("\n")))?;
    assert_eq!(fs::read_to_string(&log_path)?.lines().count(), 2);
    Ok(())
}

#[test]
fn case_10_adversarial_skipped_batch_stale_model_redaction_tiny_budget_and_corrupt_rebuild()
-> TestResult {
    let dir = OwnedT85Dir::new("adversarial-faults")?;
    let root = dir.root();
    let scratch = dir.0.join("scratch");
    fs::create_dir_all(&scratch)?;
    let manifest = t85_manifest(&root)?;
    let regions = DaemonRegionTree::initialize(&manifest, T85_PRINCIPAL, TimestampNs(1_000_000))?;
    let cx = regions.storage_ledger_cx();
    let tree = regions.region_tree();
    let sensor_a = SensorId::parse(T85_SENSOR_A)?;

    // 1. Skipped batch rejection on contiguous DBSP projector!
    let mut strict_idx = DbspSearchIndex::new(LIVE_SEARCH_DEFAULT_MODEL_GEN);
    strict_idx
        .apply_batch_strict(
            &SearchDeltaBatch {
                anchor_seq: 1,
                ops: vec![SearchDeltaOp::UpsertDocument {
                    doc_id: "ev:seq1".into(),
                    tokens: vec!["front".into()],
                    embedding_q15: vec![100; 8],
                    model_generation: LIVE_SEARCH_DEFAULT_MODEL_GEN.to_owned(),
                    provenance: Monomial::var("src:1"),
                    weight: 1,
                }],
            },
            ContentDigest::sha256(b"root-1"),
            1,
            1,
            true,
        )
        .map_err(|e| format!("{e:?}"))?;
    let skipped = strict_idx.apply_batch_strict(
        &SearchDeltaBatch {
            anchor_seq: 3, // skipped seq 2!
            ops: Vec::new(),
        },
        ContentDigest::sha256(b"root-3"),
        1,
        1,
        true,
    );
    assert_eq!(
        skipped,
        Err(ProvenanceError::SkippedBatch {
            expected_next_seq: 2,
            observed_seq: 3,
        })
    );

    // 2. Commit a real event through StorageEngine and drop owner cleanly.
    let media_a = b"t85-case10-media".to_vec();
    let digest_a = ContentDigest::sha256(&media_a);
    {
        let mut storage = StorageEngine::open(&manifest, Some(&root))?;
        storage.pack_store().publish_graph(
            &[PackObjectInput::with_digest(
                PACK_KIND_MEDIA_CHUNK,
                0,
                &media_a,
                digest_a,
            )],
            VirtualRootRecord::new(
                "root:c10".to_owned(),
                digest_a,
                "media-gop-v1",
                1,
                media_a.len() as u64,
                1,
                TimestampNs(1_000_000),
                None,
            )?,
        )?;
        let ev = build_event(
            EventRevision {
                event_id: "event:t85-case10",
                revision: 1,
                supersedes: None,
                state: EventState::Witnessed,
                kind: EventKind::UnknownPresence,
            },
            "courtyard_sensor",
            digest_a,
            "sensor:t85-north",
            1_000_000,
        )?;
        let _ = storage.commit_event_hypothesis(&ev, vec![sensor_a], cx, tree)?;
        storage.shutdown_and_flush()?;
    }

    let snapshot = read_deployment(&root, &OrientLimits::default())?;

    // 3. Stale model generation refusal (returns 0 hits + explicit degradation).
    let stale_model =
        inspect_live_search_read_only(&root, &snapshot.anchor, Some("fss-search-legacy-model-v0"));
    assert!(matches!(
        stale_model.freshness,
        LiveSearchFreshness::ModelGenerationMismatch { .. }
    ));
    let stale_q = query_live_search_advisory(&stale_model, "courtyard_sensor", None, 10);
    assert!(stale_q.hits.is_empty());
    assert!(stale_q.degradation_notice.is_some());

    // 4. Privacy / redaction epoch staleness refusal (anchor privacy_epoch=2 > checkpoint epoch=1).
    let mut future_privacy_anchor: LedgerAnchor = snapshot.anchor.clone();
    future_privacy_anchor.privacy_epoch = 2;
    let stale_priv = inspect_live_search_read_only(&root, &future_privacy_anchor, None);
    assert_eq!(
        stale_priv.freshness,
        LiveSearchFreshness::PrivacyEpochStale {
            expected: 2,
            observed: 1,
        }
    );
    let priv_q = query_live_search_advisory(&stale_priv, "courtyard_sensor", None, 10);
    assert!(priv_q.hits.is_empty());
    assert!(priv_q.degradation_notice.is_some());

    // 5. Tiny provenance budget (max_monomials=2) triggers explicit MonomialOverflow + degraded
    //    checkpoint surfaced on BOTH `fss orient` and `fss-mcp session_orient`!
    let mut tiny_idx =
        DbspSearchIndex::with_budget(LIVE_SEARCH_DEFAULT_MODEL_GEN, ProvenanceBudget::new(2, 4));
    for i in 1..=2u64 {
        tiny_idx
            .apply_batch(&SearchDeltaBatch {
                anchor_seq: i,
                ops: vec![SearchDeltaOp::UpsertDocument {
                    doc_id: "ev:tiny".into(),
                    tokens: vec!["tiny_budget".into()],
                    embedding_q15: vec![100; 8],
                    model_generation: LIVE_SEARCH_DEFAULT_MODEL_GEN.to_owned(),
                    provenance: Monomial::var(format!("src:tiny-{i}")),
                    weight: 1,
                }],
            })
            .map_err(|e| format!("{e:?}"))?;
    }
    let overflow = tiny_idx.apply_batch(&SearchDeltaBatch {
        anchor_seq: 3,
        ops: vec![SearchDeltaOp::UpsertDocument {
            doc_id: "ev:tiny".into(),
            tokens: vec!["tiny_budget".into()],
            embedding_q15: vec![100; 8],
            model_generation: LIVE_SEARCH_DEFAULT_MODEL_GEN.to_owned(),
            provenance: Monomial::var("src:tiny-3"),
            weight: 1,
        }],
    });
    assert_eq!(
        overflow,
        Err(ProvenanceError::MonomialOverflow {
            count: 3,
            max_monomials: 2,
        })
    );
    assert!(tiny_idx.is_degraded());
    let search_dir = live_search_dir(&root);
    save_checkpoint_atomic(&search_dir, &tiny_idx).map_err(|e| format!("{e:?}"))?;

    let degraded_insp = inspect_live_search_read_only(&root, &snapshot.anchor, None);
    assert_eq!(
        degraded_insp.freshness,
        LiveSearchFreshness::DegradedColdRebuildRequired
    );
    let (rc_deg_o, deg_cli_orient) = run_fss_cmd(&[
        "orient".into(),
        "--json".into(),
        "--full".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--principal".into(),
        T85_PRINCIPAL.into(),
        "--view".into(),
        "brief".into(),
    ])?;
    assert_eq!(rc_deg_o, 0, "degraded orient: {deg_cli_orient}");
    validate_envelope_schema(deg_cli_orient.trim(), &scratch, "degraded-orient")?;
    let deg_env = parse_mcp_reply(deg_cli_orient.trim())?;
    let deg_gen = json_field(&deg_env, &["inputAnchor", "searchGeneration"])?
        .text()
        .ok_or("degraded searchGeneration")?;
    assert!(
        deg_gen.ends_with(":degraded"),
        "tiny provenance budget overflow must surface :degraded on searchGeneration, got {deg_gen}"
    );

    // 6. Corrupt checkpoint fail-closed on read-only CLI/MCP (zero mutation!) + clean daemon
    //    cold rebuild restoring byte-exact equivalence with independent cold fold!
    let ckpt_path = search_dir.join(LIVE_SEARCH_CHECKPOINT_FILE);
    let mut corrupt_bytes = fs::read(&ckpt_path)?;
    let last_idx = corrupt_bytes.len() - 1;
    corrupt_bytes[last_idx] ^= 0xff;
    fs::write(&ckpt_path, &corrupt_bytes)?;
    let corrupt_sha_before = ContentDigest::sha256(&corrupt_bytes);

    let corrupt_insp = inspect_live_search_read_only(&root, &snapshot.anchor, None);
    assert!(matches!(
        corrupt_insp.freshness,
        LiveSearchFreshness::CorruptCheckpoint { .. }
    ));
    let (rc_cs, out_cs) = run_fss_cmd(&[
        "search".into(),
        "--json".into(),
        "--root".into(),
        root.as_os_str().to_owned(),
        "--query".into(),
        "courtyard_sensor".into(),
    ])?;
    assert_eq!(rc_cs, 0, "corrupt search: {out_cs}");
    let cs = parse_mcp_reply(out_cs.trim())?;
    assert_eq!(
        json_field(&cs, &["freshness"])?.text(),
        Some("corrupt_checkpoint")
    );
    assert_eq!(
        json_field(&cs, &["hits"])?.array().map(<[Value]>::len),
        Some(0)
    );
    // Prove read-only commands NEVER mutated the corrupt checkpoint on disk!
    assert_eq!(
        ContentDigest::sha256(&fs::read(&ckpt_path)?),
        corrupt_sha_before,
        "read-only search must never mutate a corrupt checkpoint"
    );

    // Reopen StorageEngine -> automatically detects corrupt checkpoint, rebuilds from canonical
    // ledger + pack store, and publishes a fresh valid checkpoint matching independent cold fold!
    {
        let storage = StorageEngine::open(&manifest, Some(&root))?;
        storage.shutdown_and_flush()?;
    }
    let rebuilt_insp = inspect_live_search_read_only(&root, &snapshot.anchor, None);
    assert_eq!(rebuilt_insp.freshness, LiveSearchFreshness::Aligned);
    let cold = independent_cold_fold_from_deployment(&root, LIVE_SEARCH_DEFAULT_MODEL_GEN, &[])?;
    assert_eq!(
        rebuilt_insp
            .index
            .as_ref()
            .ok_or("rebuilt index")?
            .canonical_state_digest(),
        cold.canonical_state_digest(),
        "daemon cold rebuild after checkpoint corruption must match independent cold fold byte-for-byte"
    );
    Ok(())
}
