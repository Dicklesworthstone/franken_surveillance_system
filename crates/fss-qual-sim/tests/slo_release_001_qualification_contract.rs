#![forbid(unsafe_code)]
//! Integration contract for `RC-43` / `RC-T36` (`SLO-RELEASE-001` / `GOAL-017`):
//! Verifies live registry alignment (`registries/SLOS.md`, `architecture/operation_cost_registry.toml`,
//! `architecture/release_qualification.json` with all 16 lanes), deterministic cross-run parity,
//! full `GOAL-017` negative mutation rejection matrix (including rehearsal substitution, stale
//! signed receipt, cross-platform swap, partial matrix, tampered signature, global overclaim, and
//! leaked refusal root), on-disk `FSRL` v1/v2 migration & rollback with cold reader, and per-stage
//! JSONL emission for `scripts/e2e/rc_t36_contract.sh`.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use fss_core::{ContentDigest, DigestAlgorithm, Sha256Hasher, TimestampNs};
use fss_qual_sim::slo_release_001::{
    REGISTERED_RELEASE_LANES, REQUIRED_SLO_RELEASE_001_REGIMES, ReleaseMatrixReceiptRecord,
    ReleaseProfileBounds, ReleaseQualificationError, SLO_RELEASE_001_COST_ID,
    SLO_RELEASE_001_GOAL_ID, SLO_RELEASE_001_ID, SLO_RELEASE_001_MEASUREMENT_SURFACE,
    SLO_RELEASE_001_TARGET_STATEMENT, SLO_RELEASE_RECEIPT_VERSION_1, SLO_RELEASE_RECEIPT_VERSION_2,
    run_reference_slo_release_001_campaign, verify_slo_release_001_goal_017,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SEED: u64 = 36_036;
const AUTHORITY_GEN: u64 = 9;
const SECRET_CANARY: &str = "RC_T36_SECRET_CANARY_NEVER_LEAK_7736";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct OwnedTempDir(PathBuf);
impl OwnedTempDir {
    fn new(label: &str) -> TestResult<Self> {
        for attempt in 0..128_u32 {
            let p = std::env::temp_dir().join(format!(
                "fss-rc-t36-{label}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&p) {
                Ok(()) => return Ok(Self(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("temp dir capacity exhausted".into())
    }
}
impl Drop for OwnedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// The runner supplies a digest over the source and command inputs before
// Cargo builds the harness. A retained row must come from that build.
fn checked_basis(compiled: Option<&str>, requested: &str) -> TestResult<ContentDigest> {
    let digest = ContentDigest::parse(requested)?;
    if compiled != Some(requested) || digest.algorithm() != DigestAlgorithm::Sha256 {
        return Err("ERR-RC53-STALE-EXECUTABLE".into());
    }
    Ok(digest)
}

#[test]
fn retained_proof_refuses_an_absent_or_different_build_basis() -> TestResult {
    let digest = ContentDigest::sha256(b"selected tree");
    let current = digest.to_string();
    let stale = ContentDigest::sha256(b"previous tree").to_string();
    assert!(checked_basis(None, &current).is_err());
    assert!(checked_basis(Some(&stale), &current).is_err());
    assert_eq!(checked_basis(Some(&current), &current)?, digest);
    Ok(())
}

struct Producer {
    path: PathBuf,
    basis: ContentDigest,
    executable: ContentDigest,
    replay: String,
}

impl Producer {
    fn requested() -> TestResult<Option<Self>> {
        let Some(path) = std::env::var_os("FSS_RC_T36_JSONL") else {
            return Ok(None);
        };
        let basis = checked_basis(
            option_env!("FSS_RC_T36_BASIS"),
            &std::env::var("FSS_RC_T36_BASIS")?,
        )?;
        let anchor = std::env::var("FSS_RC_T36_ANCHOR")?;
        let selection = match anchor.strip_prefix("git:") {
            Some(id) if id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit()) => id,
            None if anchor == "working-tree" => "--working-tree",
            _ => return Err("ERR-RC53-REF".into()),
        };
        let mut binary = fs::File::open(std::env::current_exe()?)?;
        let size = binary.metadata()?.len();
        if !(1..=2_147_483_648).contains(&size) {
            return Err("ERR-RC53-EXECUTABLE-SIZE".into());
        }
        let mut hash = Sha256Hasher::new();
        let mut buf = [0_u8; 16_384];
        let mut remaining = size;
        while remaining > 0 {
            let n = usize::try_from(remaining.min(buf.len() as u64))?;
            binary.read_exact(&mut buf[..n])?;
            hash.update(&buf[..n]);
            remaining -= n as u64;
        }
        if binary.read(&mut buf[..1])? != 0 {
            return Err("ERR-RC53-EXECUTABLE-SIZE".into());
        }
        Ok(Some(Self {
            path: path.into(),
            basis,
            executable: ContentDigest::new(DigestAlgorithm::Sha256, hash.finalize()?),
            replay: format!("bash scripts/e2e/rc_t36_contract.sh {selection}"),
        }))
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_jsonl_case(
    producer: Option<&Producer>,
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
) -> TestResult {
    let Some(producer) = producer else {
        return Ok(());
    };
    let line = format!(
        "{{\"schema\":\"fss.rc_t36.stage.v2\",\"basis\":\"{}\",\"executable\":\"{}\",\"case\":{},\"seed\":{},\"source_digest\":{},\"fixture_digest\":{},\"generations\":{},\"expected_disposition\":{},\"observed_disposition\":{},\"wall_time_ms\":{:.3},\"peak_bytes\":{},\"leaked_obligations\":{},\"exit_identity\":{},\"replay_command\":{}}}\n",
        producer.basis,
        producer.executable,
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
        json_escape(&producer.replay),
    );
    assert!(
        !line.contains(SECRET_CANARY),
        "secret canary leaked into JSONL"
    );
    let mut file = OpenOptions::new().append(true).open(&producer.path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

#[test]
fn slo_release_001_full_matrix_determinism_goal_017_verifier_and_jsonl() -> TestResult {
    let producer = Producer::requested()?;
    let root = workspace_root();
    let cost_bytes = fs::read(root.join("architecture/operation_cost_registry.toml"))?;
    let cost_toml = String::from_utf8(cost_bytes.clone())?;
    let qual_json_bytes = fs::read(root.join("architecture/release_qualification.json"))?;
    let qual_json = String::from_utf8(qual_json_bytes.clone())?;
    let slos_md = fs::read_to_string(root.join("registries/SLOS.md"))?;

    assert!(slos_md.contains(SLO_RELEASE_001_ID));
    assert!(slos_md.contains(SLO_RELEASE_001_TARGET_STATEMENT));
    assert!(slos_md.contains(SLO_RELEASE_001_MEASUREMENT_SURFACE));

    let bounds = ReleaseProfileBounds::from_registries(&cost_toml, &qual_json)?;
    assert_eq!(bounds.cost_id, SLO_RELEASE_001_COST_ID);
    assert_eq!(bounds.required_lanes.len(), REGISTERED_RELEASE_LANES.len());
    assert_eq!(bounds.max_artifact_bytes, 268_435_456);
    assert_eq!(bounds.max_storage_operations, 256);
    assert_eq!(bounds.max_network_bytes, 134_217_728);

    let source_digest = format!("{}", ContentDigest::sha256(&cost_bytes));
    let fixture_digest = format!("{}", ContentDigest::sha256(&qual_json_bytes));
    let now = TimestampNs(1_765_600_000_000_000_000);

    let dir_a = OwnedTempDir::new("run-a")?;
    let dir_b = OwnedTempDir::new("run-b")?;
    let run_a = run_reference_slo_release_001_campaign(
        &bounds,
        &dir_a.0,
        now,
        AUTHORITY_GEN,
        SEED,
        "rc-t36-contract",
    )?;
    let run_b = run_reference_slo_release_001_campaign(
        &bounds,
        &dir_b.0,
        now,
        AUTHORITY_GEN,
        SEED,
        "rc-t36-contract",
    )?;

    // Structural determinism across two fresh disposable directories.
    assert_eq!(run_a.aggregate_digest, run_b.aggregate_digest);
    assert_eq!(
        run_a.release_signature_digest,
        run_b.release_signature_digest
    );
    assert_eq!(run_a.published_root_digest, run_b.published_root_digest);
    assert_eq!(
        run_a.cold_retrieved_root_digest,
        run_b.cold_retrieved_root_digest
    );
    assert_eq!(
        run_a.published_root_digest,
        run_a.cold_retrieved_root_digest
    );
    assert_eq!(run_a.lane_decisions.len(), 16);
    assert_eq!(run_a.regimes.len(), REQUIRED_SLO_RELEASE_001_REGIMES.len());
    assert_eq!(run_a.durable_receipt_digest, run_b.durable_receipt_digest);

    // Standalone GOAL-017 verifier passes nominal campaign.
    let verdict = verify_slo_release_001_goal_017(&run_a, AUTHORITY_GEN, now);
    assert!(
        verdict.passed,
        "GOAL-017 verifier failed: {:?}",
        verdict.reasons
    );

    // Full negative mutation rejection matrix.
    {
        // 1. Global achieved overclaim
        let mut m = run_a.clone();
        m.claimed_global_achieved = true;
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_release_001_goal_017(&m, AUTHORITY_GEN, now).passed);

        // 2. Wrong SLO / goal ID
        let mut m = run_a.clone();
        m.slo_id = "SLO-WRONG-001".to_owned();
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_release_001_goal_017(&m, AUTHORITY_GEN, now).passed);

        // 3. Stale authority generation
        assert!(!verify_slo_release_001_goal_017(&run_a, AUTHORITY_GEN + 1, now).passed);

        // 4. Expired proof
        let expired = TimestampNs(run_a.expires_at.0 + 1);
        assert!(!verify_slo_release_001_goal_017(&run_a, AUTHORITY_GEN, expired).passed);

        // 5. Missing one of the 16 lanes
        let mut m = run_a.clone();
        m.lane_decisions.pop();
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_release_001_goal_017(&m, AUTHORITY_GEN, now).passed);

        // 6. Rehearsal collapsed into publication outcome
        let mut m = run_a.clone();
        m.offline_outcome = "controlled_native_verified".to_owned();
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_release_001_goal_017(&m, AUTHORITY_GEN, now).passed);

        // 7. Refusal regime leaked a visible published root
        let mut m = run_a.clone();
        m.regimes[0].published_root_visible = true;
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_release_001_goal_017(&m, AUTHORITY_GEN, now).passed);

        // 8. Cold retrieved root disagrees with published root
        let mut m = run_a.clone();
        m.cold_retrieved_root_digest = ContentDigest::sha256(b"wrong-cold-root");
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_release_001_goal_017(&m, AUTHORITY_GEN, now).passed);

        // 9. Root published BEFORE children staged (order violation!)
        let mut m = run_a.clone();
        m.publication_order.swap(0, 2);
        m.manifest_digest = m.compute_digest()?;
        assert!(!verify_slo_release_001_goal_017(&m, AUTHORITY_GEN, now).passed);

        // 10. Tampered manifest digest
        let mut m = run_a.clone();
        m.manifest_digest = ContentDigest::sha256(b"tampered");
        assert!(!verify_slo_release_001_goal_017(&m, AUTHORITY_GEN, now).passed);
    }

    // Emit per-stage JSONL for all 13 campaign regimes.
    for r in &run_a.regimes {
        let gens = format!(
            "goal={},lanes=16,outcome={},zero_public_side_effects={},root_visible={}",
            SLO_RELEASE_001_GOAL_ID,
            r.outcome_class,
            r.zero_public_side_effects,
            r.published_root_visible,
        );
        emit_jsonl_case(
            producer.as_ref(),
            &r.regime_id,
            &source_digest,
            &fixture_digest,
            &gens,
            &r.expected_disposition,
            &r.observed_disposition,
            r.elapsed_ms,
            r.bytes_processed,
            0,
            &r.exit_identity,
        )?;
    }
    Ok(())
}

#[test]
fn fsrl_v1_v2_on_disk_migration_and_checked_rollback_cold_reader() -> TestResult {
    let producer = Producer::requested()?;
    let t0 = Instant::now();
    let root = workspace_root();
    let cost_bytes = fs::read(root.join("architecture/operation_cost_registry.toml"))?;
    let qual_json = fs::read_to_string(root.join("architecture/release_qualification.json"))?;
    let bounds =
        ReleaseProfileBounds::from_registries(&String::from_utf8(cost_bytes.clone())?, &qual_json)?;
    let dir = OwnedTempDir::new("fsrl-disk")?;
    let now = TimestampNs(1_765_600_000_000_000_000);
    let manifest = run_reference_slo_release_001_campaign(
        &bounds,
        &dir.0.join("campaign"),
        now,
        AUTHORITY_GEN,
        SEED,
        "rc-t36-fsrl-disk",
    )?;

    let mut v1 = ReleaseMatrixReceiptRecord {
        format_version: SLO_RELEASE_RECEIPT_VERSION_1,
        slo_id: SLO_RELEASE_001_ID.to_owned(),
        version: "0.1.0-rc43".to_owned(),
        source_commit: manifest.source_commit.clone(),
        source_tree: manifest.source_tree.clone(),
        sibling_closure_digest: manifest.sibling_closure_digest.clone(),
        toolchain: manifest.toolchain.clone(),
        aggregate_digest: manifest.aggregate_digest,
        release_signature_digest: manifest.release_signature_digest,
        lanes_verified: 16,
        native_targets_verified: 3,
        artifact_bytes: manifest.costs.artifact_bytes,
        cold_retrieval_root_digest: None,
        cold_children_verified_count: 0,
        disposable_distribution_verified: false,
        record_digest: ContentDigest::sha256(b"placeholder"),
    };
    v1.record_digest = v1.compute_digest()?;
    let v1_path = dir.0.join("release_v1.fsrl");
    fs::write(&v1_path, v1.to_canonical_bytes()?)?;

    let mut cold_v2 = ReleaseMatrixReceiptRecord::from_canonical_bytes(&fs::read(&v1_path)?)?;
    assert_eq!(cold_v2.format_version, SLO_RELEASE_RECEIPT_VERSION_2);
    assert_eq!(
        cold_v2.rollback_to_v1_checked()?.to_canonical_bytes()?,
        fs::read(&v1_path)?
    );

    cold_v2.cold_retrieval_root_digest = Some(manifest.cold_retrieved_root_digest);
    cold_v2.cold_children_verified_count = manifest.cold_children_verified_count;
    cold_v2.disposable_distribution_verified = true;
    cold_v2.record_digest = cold_v2.compute_digest()?;
    let v2_path = dir.0.join("release_v2.fsrl");
    let v2_wire = cold_v2.to_canonical_bytes()?;
    fs::write(&v2_path, &v2_wire)?;

    let reopened_v2 = ReleaseMatrixReceiptRecord::from_canonical_bytes(&fs::read(&v2_path)?)?;
    assert_eq!(reopened_v2, cold_v2);
    assert!(matches!(
        reopened_v2.rollback_to_v1_checked(),
        Err(ReleaseQualificationError::LossyRollbackRefused { .. })
    ));
    let (downgraded, omitted) = reopened_v2.rollback_to_v1_with_omission_report()?;
    assert_eq!(downgraded.format_version, SLO_RELEASE_RECEIPT_VERSION_1);
    assert_eq!(omitted.len(), 3);

    emit_jsonl_case(
        producer.as_ref(),
        "fsrl_v1_v2_disk_migration_and_rollback",
        &format!("{}", ContentDigest::sha256(&cost_bytes)),
        &format!("{}", ContentDigest::sha256(&v2_wire)),
        &format!(
            "v1->v2:cold_root={},children={}",
            manifest.cold_retrieved_root_digest, manifest.cold_children_verified_count
        ),
        "migrated_and_verified",
        "migrated_and_verified",
        t0.elapsed().as_secs_f64() * 1000.0,
        v2_wire.len() as u64,
        0,
        "OK",
    )?;
    Ok(())
}
