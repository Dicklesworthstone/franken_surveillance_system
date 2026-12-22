#![forbid(unsafe_code)]
//! Integration contract for `RC-41` / `RC-T34` (`SLO-MODEL-001` / `GATE-050`):
//! Verifies normative registry binding (`COST-MODEL-IMPORT-001` + `registries/SLOS.md`),
//! bit-identical determinism across two campaigns, complete `GATE-050` negative mutation rejection
//! matrix, durable on-disk `FSMQ` v1/v2 migration & rollback with independent cold reader, and
//! per-stage JSONL emission for `scripts/e2e/rc_t34_contract.sh`.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use fss_core::{ContentDigest, TimestampNs};
use fss_qual_sim::slo_model_001::{
    ModelProfileBounds, ModelQualificationError, ModelQualificationReceiptRecord,
    REQUIRED_SLO_MODEL_001_REGIMES, SLO_MODEL_001_COST_ID, SLO_MODEL_001_GATE_ID,
    SLO_MODEL_001_ID, SLO_MODEL_001_MEASUREMENT_SURFACE, SLO_MODEL_001_TARGET_STATEMENT,
    SLO_MODEL_RECEIPT_VERSION_1, SLO_MODEL_RECEIPT_VERSION_2, run_reference_slo_model_001_campaign,
    verify_slo_model_001_gate_050,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SEED: u64 = 34_034;
const AUTHORITY_GEN: u64 = 7;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[allow(clippy::too_many_arguments)]
fn emit_jsonl_case(
    case: &str,
    source_digest: &str,
    fixture_digest: &str,
    generations: &str,
    expected_disposition: &str,
    observed_disposition: &str,
    wall_time_ms: f64,
    peak_bytes: u64,
    leaked_obligations: u64,
    exit_identity: &str,
    replay_command: &str,
) -> TestResult {
    let Ok(path) = std::env::var("FSS_RC_T34_JSONL") else {
        return Ok(());
    };
    if path.trim().is_empty() {
        return Ok(());
    }
    let line = format!(
        "{{\"case\":{},\"seed\":{},\"source_digest\":{},\"fixture_digest\":{},\"generations\":{},\"expected_disposition\":{},\"observed_disposition\":{},\"wall_time_ms\":{:.3},\"peak_bytes\":{},\"leaked_obligations\":{},\"exit_identity\":{},\"replay_command\":{}}}\n",
        json_escape(case),
        SEED,
        json_escape(source_digest),
        json_escape(fixture_digest),
        json_escape(generations),
        json_escape(expected_disposition),
        json_escape(observed_disposition),
        wall_time_ms,
        peak_bytes,
        leaked_obligations,
        json_escape(exit_identity),
        json_escape(replay_command),
    );
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

struct OwnedTempDir(PathBuf);
impl OwnedTempDir {
    fn new(label: &str) -> TestResult<Self> {
        for attempt in 0..128_u32 {
            let p = std::env::temp_dir().join(format!(
                "fss-rc-t34-{label}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&p) {
                Ok(()) => return Ok(Self(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("temp dir exhaustion".into())
    }
}
impl Drop for OwnedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn slo_model_001_campaign_determinism_gate_050_verifier_and_jsonl() -> TestResult {
    // 1. Verify live normative registries agree verbatim with module constants.
    let root = workspace_root();
    let cost_toml_bytes = fs::read(root.join("architecture/operation_cost_registry.toml"))?;
    let cost_toml = String::from_utf8(cost_toml_bytes.clone())?;
    let slos_md_bytes = fs::read(root.join("registries/SLOS.md"))?;
    let slos_md = String::from_utf8(slos_md_bytes.clone())?;
    assert!(slos_md.contains(SLO_MODEL_001_ID));
    assert!(slos_md.contains(SLO_MODEL_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_MODEL_001_MEASUREMENT_SURFACE));

    let bounds = ModelProfileBounds::from_registry_toml(&cost_toml)?;
    assert_eq!(bounds.cost_id, SLO_MODEL_001_COST_ID);
    assert_eq!(bounds.max_package_bytes, 104_857_600);
    assert_eq!(bounds.max_storage_operations, 64);
    assert!((bounds.max_import_latency_ms - 1500.0).abs() < f64::EPSILON);

    let source_digest = format!("{}", ContentDigest::sha256(&cost_toml_bytes));
    let fixture_digest = format!("{}", ContentDigest::sha256(&slos_md_bytes));
    let now = TimestampNs(1_700_000_500_000_000_000);

    // 2. Execute two independent deterministic campaigns with identical seed & verify bit-identical
    //    structural digests across every bound stage (excluding wall-clock elapsed_ms).
    let run_a = run_reference_slo_model_001_campaign(
        &bounds,
        now,
        AUTHORITY_GEN,
        SEED,
        "rc-t34-contract",
    )?;
    let run_b = run_reference_slo_model_001_campaign(
        &bounds,
        now,
        AUTHORITY_GEN,
        SEED,
        "rc-t34-contract",
    )?;

    assert_eq!(
        run_a.join_report.package_root_digest,
        run_b.join_report.package_root_digest
    );
    assert_eq!(
        run_a.join_report.weights_digest,
        run_b.join_report.weights_digest
    );
    assert_eq!(
        run_a.join_report.ir_graph_digest,
        run_b.join_report.ir_graph_digest
    );
    assert_eq!(
        run_a.join_report.memory_plan_digest,
        run_b.join_report.memory_plan_digest
    );
    assert_eq!(
        run_a.join_report.arena_plan_digest,
        run_b.join_report.arena_plan_digest
    );
    assert_eq!(
        run_a.join_report.within_bound_case_digest,
        run_b.join_report.within_bound_case_digest
    );
    assert_eq!(
        run_a.join_report.over_bound_case_digest,
        run_b.join_report.over_bound_case_digest
    );
    assert_eq!(
        run_a.join_report.activation_receipt_digest,
        run_b.join_report.activation_receipt_digest
    );
    assert_eq!(
        run_a.join_report.post_restart_active_digest,
        run_b.join_report.post_restart_active_digest
    );
    assert_eq!(
        run_a.repaired_join_report.reverified_weights_digest,
        run_a.repaired_join_report.weights_digest
    );
    assert_eq!(
        run_a.repaired_join_report.post_restart_active_digest,
        run_a.repaired_join_report.activation_receipt_digest
    );
    assert!(run_a.repaired_join_report.repair_symbols_used > 0);
    assert_eq!(run_a.regimes.len(), REQUIRED_SLO_MODEL_001_REGIMES.len());

    // 3. Standalone GATE-050 verifier passes nominal campaign.
    let verdict = verify_slo_model_001_gate_050(&run_a, AUTHORITY_GEN, now);
    assert!(verdict.passed, "GATE-050 failed: {:?}", verdict.reasons);

    // 4. Negative mutation rejection matrix: every single tamper/overclaim/staleness must FAIL!
    {
        // (a) Global achieved overclaim
        let mut m = run_a.clone();
        m.claimed_global_achieved = true;
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_model_001_gate_050(&m, AUTHORITY_GEN, now).passed);

        // (b) Wrong SLO ID
        let mut m = run_a.clone();
        m.slo_id = "SLO-WRONG-999".to_owned();
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_model_001_gate_050(&m, AUTHORITY_GEN, now).passed);

        // (c) Wrong gate ID
        let mut m = run_a.clone();
        m.gate_id = "GATE-999".to_owned();
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_model_001_gate_050(&m, AUTHORITY_GEN, now).passed);

        // (d) Stale authority generation
        assert!(!verify_slo_model_001_gate_050(&run_a, AUTHORITY_GEN + 1, now).passed);

        // (e) Expired proof
        let expired = TimestampNs(run_a.expires_at.0 + 1);
        assert!(!verify_slo_model_001_gate_050(&run_a, AUTHORITY_GEN, expired).passed);

        // (f) Tampered manifest digest
        let mut m = run_a.clone();
        m.manifest_digest = ContentDigest::sha256(b"tampered");
        assert!(!verify_slo_model_001_gate_050(&m, AUTHORITY_GEN, now).passed);

        // (g) Zero bound in profile
        let mut m = run_a.clone();
        m.bounds.max_package_bytes = 0;
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_model_001_gate_050(&m, AUTHORITY_GEN, now).passed);

        // (h) Invalid replacement candidate altered active generation
        let mut m = run_a.clone();
        m.regimes[1].post_active_generation = Some("model:slo-model-001:corrupt".to_owned());
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_model_001_gate_050(&m, AUTHORITY_GEN, now).passed);

        // (i) Restart reader active digest disagrees with activation receipt
        let mut m = run_a.clone();
        m.join_report.post_restart_active_digest = ContentDigest::sha256(b"wrong-restart-digest");
        m.join_report.join_digest = m.join_report.compute_digest()?;
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_model_001_gate_050(&m, AUTHORITY_GEN, now).passed);

        // (j) Non-sealed quality split
        let mut m = run_a.clone();
        m.join_report.quality_split = "dev".to_owned();
        m.join_report.join_digest = m.join_report.compute_digest()?;
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_model_001_gate_050(&m, AUTHORITY_GEN, now).passed);

        // (k) Unquarantined foreign oracle
        let mut m = run_a.clone();
        m.join_report.foreign_oracle_quarantined = false;
        m.join_report.join_digest = m.join_report.compute_digest()?;
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_model_001_gate_050(&m, AUTHORITY_GEN, now).passed);

        // (l) Missing required regime
        let mut m = run_a.clone();
        m.regimes.pop();
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_model_001_gate_050(&m, AUTHORITY_GEN, now).passed);
    }

    // 5. Emit per-stage JSONL for all 9 campaign regimes.
    for r in &run_a.regimes {
        let gens = format!(
            "prior={},post={},gate={}",
            r.prior_active_generation.as_deref().unwrap_or("none"),
            r.post_active_generation.as_deref().unwrap_or("none"),
            SLO_MODEL_001_GATE_ID,
        );
        emit_jsonl_case(
            &r.regime_id,
            &source_digest,
            &fixture_digest,
            &gens,
            &r.expected_disposition,
            &r.observed_disposition,
            r.elapsed_ms,
            r.peak_arena_bytes.max(r.bytes_processed),
            0,
            &r.exit_identity,
            "scripts/e2e/rc_t34_contract.sh --working-tree",
        )?;
    }
    Ok(())
}

#[test]
fn fsmq_v1_v2_on_disk_migration_and_checked_rollback_cold_reader() -> TestResult {
    let t0 = Instant::now();
    let dir = OwnedTempDir::new("fsmq-disk")?;
    let root = workspace_root();
    let cost_toml_bytes = fs::read(root.join("architecture/operation_cost_registry.toml"))?;
    let bounds = ModelProfileBounds::from_registry_toml(&String::from_utf8(cost_toml_bytes.clone())?)?;
    let now = TimestampNs(1_700_000_500_000_000_000);
    let manifest = run_reference_slo_model_001_campaign(
        &bounds,
        now,
        AUTHORITY_GEN,
        SEED,
        "rc-t34-fsmq-disk",
    )?;
    let jr = &manifest.join_report;

    // Persist a v1 receipt on disk, reopen with independent cold reader -> upgraded to v2!
    let mut v1 = ModelQualificationReceiptRecord {
        format_version: SLO_MODEL_RECEIPT_VERSION_1,
        slo_id: SLO_MODEL_001_ID.to_owned(),
        model_id: jr.model_id.clone(),
        model_generation: jr.model_generation.clone(),
        target_platform: jr.target_platform.clone(),
        calibration_generation: jr.calibration_generation.clone(),
        package_root_digest: jr.package_root_digest,
        weights_digest: jr.weights_digest,
        operator_table_digest: jr.operator_table_freeze_digest.clone(),
        ir_graph_digest: jr.ir_graph_digest,
        memory_plan_digest: jr.memory_plan_digest,
        arena_plan_digest: jr.arena_plan_digest,
        differential_case_digest: jr.within_bound_case_digest,
        activation_receipt_digest: jr.activation_receipt_digest,
        quality_split: jr.quality_split.clone(),
        package_bytes: jr.package_bytes,
        peak_arena_bytes: jr.peak_arena_bytes,
        repair_symbols_used: jr.repair_symbols_used,
        repair_bytes_recovered: jr.repair_bytes_recovered,
        elapsed_ms_bits: jr.elapsed_ms.to_bits(),
        post_restart_active_digest: None,
        independent_reader_verified: false,
        kernel_selection_note: None,
        record_digest: ContentDigest::sha256(b"placeholder"),
    };
    v1.record_digest = v1.compute_digest()?;
    let v1_path = dir.0.join("receipt_v1.fsmq");
    fs::write(&v1_path, v1.to_canonical_bytes()?)?;

    let mut cold_v2 = ModelQualificationReceiptRecord::from_canonical_bytes(&fs::read(&v1_path)?)?;
    assert_eq!(cold_v2.format_version, SLO_MODEL_RECEIPT_VERSION_2);
    assert_eq!(
        cold_v2.rollback_to_v1_checked()?.to_canonical_bytes()?,
        fs::read(&v1_path)?
    );

    // Enrich with v2 post-restart verification, persist to disk, cold-read back, confirm checked
    // rollback refuses silent loss while omission-reported rollback lists every dropped field!
    cold_v2.post_restart_active_digest = Some(jr.post_restart_active_digest);
    cold_v2.independent_reader_verified = true;
    cold_v2.kernel_selection_note = Some("optimized-cpu==default".to_owned());
    cold_v2.record_digest = cold_v2.compute_digest()?;
    let v2_path = dir.0.join("receipt_v2.fsmq");
    let v2_wire = cold_v2.to_canonical_bytes()?;
    fs::write(&v2_path, &v2_wire)?;

    let reopened_v2 = ModelQualificationReceiptRecord::from_canonical_bytes(&fs::read(&v2_path)?)?;
    assert_eq!(reopened_v2, cold_v2);
    assert!(matches!(
        reopened_v2.rollback_to_v1_checked(),
        Err(ModelQualificationError::LossyRollbackRefused { .. })
    ));
    let (downgraded, omitted) = reopened_v2.rollback_to_v1_with_omission_report()?;
    assert_eq!(downgraded.format_version, SLO_MODEL_RECEIPT_VERSION_1);
    assert_eq!(omitted.len(), 3);

    emit_jsonl_case(
        "fsmq_v1_v2_disk_migration_and_rollback",
        &format!("{}", ContentDigest::sha256(&cost_toml_bytes)),
        &format!("{}", ContentDigest::sha256(&v2_wire)),
        &format!(
            "v1->v2:{},restart_digest={}",
            jr.model_generation, jr.post_restart_active_digest
        ),
        "migrated_and_verified",
        "migrated_and_verified",
        t0.elapsed().as_secs_f64() * 1000.0,
        v2_wire.len() as u64,
        0,
        "OK",
        "scripts/e2e/rc_t34_contract.sh --working-tree",
    )?;
    Ok(())
}
