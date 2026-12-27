#![forbid(unsafe_code)]
//! RC-T169/T170. Use the daemon writer and cold readers across an actual change of format.

use super::*;
use fss_daemon::{
    DaemonStartConfig, DaemonSupervisor, SiteManifest, SyntheticCameraControl,
    SyntheticCameraDriver,
};
use fss_reference::ingest::privacy_mask::{binding_digest, current_mask, superseded_bindings};
use fss_reference::migration::{MigrationRequest, migrate_v1_to_v2};
use fss_reference::retained_source::{ImmutableRetainedReadLimits, ImmutableRetainedSource};

pub(super) fn inventory_bytes(
    root: &Path,
) -> Test<std::collections::BTreeMap<PathBuf, ContentDigest>> {
    let mut inventory = std::collections::BTreeMap::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for child in fs::read_dir(dir)? {
            let child = child?;
            if child.file_type()?.is_dir() {
                dirs.push(child.path());
            } else {
                assert!(child.file_type()?.is_file());
                let bytes = fs::read(child.path())?;
                inventory.insert(child.path(), ContentDigest::sha256(&bytes));
            }
        }
    }
    Ok(inventory)
}

pub(super) fn publish(root: &Path, policy: &PrivacyMaskPolicy) -> Test<u64> {
    let manifest = SiteManifest::parse_json(&format!(
        r#"{{"schema":"fss.site_manifest.v1","site_id":"{SITE}",
        "deployment_root":"{}","ring_cap_bytes":67108864,"pack_target_bytes":65536,
        "scrub_budget_bytes_per_tick":1048576,"cameras":[{{
        "sensor_id":"sensor:driveway-cam","adapter":"synthetic","endpoint":"synthetic://driveway",
        "zone_id":"driveway","dimensions":[96,64],"failure_domains":["clock:driveway"],
        "reconnect_min_ms":200,"reconnect_max_ms":2000,"stall_timeout_ms":5000,
        "ring_max_frames":64,"ring_max_bytes":262144,"gop_frames":1}}]}}"#,
        root.display(),
    ))?;
    let start = 1_700_000_010_000_000_000;
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.started_at_ns = start;
    cfg.enable_ipc = false;
    cfg.handle_os_signals = false;
    let entry = cfg.manifest.cameras.first().ok_or("camera")?;
    let control = SyntheticCameraControl::new(entry.sensor_id.clone());
    cfg.custom_drivers.insert(
        entry.sensor_id.clone(),
        Box::new(SyntheticCameraDriver::new(entry, control)),
    );
    let mut daemon = DaemonSupervisor::start(cfg)?;
    let generation = daemon.declare_privacy_mask(policy, start + 1);
    daemon.shutdown_graceful()?;
    Ok(generation?)
}

fn assert_inventory(
    fixture: &OpsFixture,
    policy: &PrivacyMaskPolicy,
    generation: u64,
    mut prior: Vec<ContentDigest>,
) -> Test {
    let sensor = policy.sensor_id();
    let before = inventory_bytes(&fixture.root)?;
    let (_, cx) = write_authority(&fixture.root)?;
    let limits = ImmutableRetainedReadLimits {
        snapshot: OrientLimits::default(),
        max_read_bytes: 64 * 1024 * 1024,
        max_read_objects: 16_384,
    };
    let owner = ImmutableRetainedSource::open(&fixture.root, limits, &cx)?;
    let binding = current_mask(&owner, sensor)?;
    assert_eq!(binding.policy_digest(), Some(policy.digest()));
    assert_eq!(binding.policy(), Some(policy));
    prior.sort_unstable();
    assert_eq!(superseded_bindings(&owner, sensor)?, prior);
    owner.revalidate()?;
    eprintln!(
        "RC-T169 generation={generation} policy={} files={} reads={:?}",
        policy.digest(),
        before.len(),
        owner.usage()
    );
    drop(owner);
    cx.drain_and_finalize();

    let selected = r#"{"target":"privacy-masks","sensor":"sensor:driveway-cam"}"#;
    let replies = fixture.run_mcp_session(&[CAP_AGENT_QUERY], &[(2, "query", selected.into())])?;
    let (failed, envelope) = extract_envelope(&replies[0])?;
    assert!(!failed, "{envelope:?}");
    let payload = field(&envelope, "payload")?;
    let rows = field(payload, "masks")?.array().ok_or("masks")?;
    assert_eq!(rows.len(), 1);
    let mask = field(&rows[0], "mask")?;
    assert_eq!(text(mask, "policy_digest")?, policy.digest().to_text());
    assert_eq!(
        field(mask, "policy_generation")?.integer(),
        Some(generation.into())
    );
    let impact = field(&rows[0], "coverageImpact")?;
    assert_eq!(field(impact, "maskedPixels")?.integer(), Some(768));
    assert!(!bool_field(impact, "absenceAuthorized")?);
    assert!(!bool_field(payload, "effectsAuthorized")?);
    for args in [
        &["query", "--target", "privacy-masks"][..],
        &["privacy", "list"][..],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_fss"))
            .args(args)
            .args([
                "--sensor",
                sensor.as_str(),
                "--json",
                "--principal",
                PRINCIPAL,
                "--capability",
                CAP_AGENT_QUERY,
                "--root",
            ])
            .arg(&fixture.root)
            .output()?;
        assert!(result.status.success(), "{result:?}");
        let cli = checked_cli(&result)?;
        assert_eq!(field(&cli, "payload")?, payload);
    }
    assert_eq!(inventory_bytes(&fixture.root)?, before);
    Ok(())
}

#[test]
fn native_mask_inventory_uses_the_daemon_policy_child() -> Test {
    let mut fixture = OpsFixture::build("daemon-mask")?;
    fixture.root = fixture.dir.join("native");
    let sensor = SensorId::parse("sensor:driveway-cam")?;
    let policy = PrivacyMaskPolicy::new(sensor, [96, 64], &[[8, 8, 32, 24]])?;
    assert_eq!(publish(&fixture.root, &policy)?, 1);
    assert_inventory(&fixture, &policy, 1, vec![binding_digest(None)])
}

#[test]
fn mixed_mask_inventory_keeps_the_historical_analysis_and_updates_current_privacy() -> Test {
    let sensor = SensorId::parse("sensor:driveway-cam")?;
    let initial = PrivacyMaskPolicy::new(sensor.clone(), [96, 64], &[[0, 0, 8, 8]])?;
    let mut fixture = OpsFixture::build_with_policy("mixed-mask", Some(&initial))?;
    let before = inventory_bytes(&fixture.root)?;
    let original = read_deployment(&fixture.root, &OrientLimits::default())?;
    let historical = original.coverage;
    assert!(!historical.is_empty());
    assert!(historical.iter().any(|row| row.supports_coverage_decisions()
        && row.record.witnesses().next().is_some()));
    for row in &historical {
        assert_eq!(row.privacy_policy_digest, Some(initial.digest()));
        assert_eq!(row.privacy_generation, Some(1));
    }
    let destination = fixture.dir.join("v2");
    let receipt = migrate_v1_to_v2(&MigrationRequest::new(&fixture.root, &destination), &|| {
        false
    })?;
    assert_eq!(original.anchor, receipt.source_v1_anchor);
    assert_eq!(inventory_bytes(&fixture.root)?, before);
    let migrated = read_deployment(&destination, &OrientLimits::default())?;
    assert_eq!(migrated.anchor, receipt.dest_v2_anchor);
    assert_eq!(migrated.coverage, historical);
    eprintln!(
        "RC-T170 batches={} objects={} coverage={} original={} migrated={} receipt={}",
        receipt.batches_migrated,
        receipt.objects_migrated,
        historical.len(),
        receipt.source_v1_ledger_root,
        receipt.dest_v2_merkle_root,
        receipt.receipt_digest
    );
    fixture.root = destination;
    assert_eq!(
        read_deployment(&fixture.root, &OrientLimits::default())?.coverage,
        historical
    );
    let next = PrivacyMaskPolicy::new(sensor, [96, 64], &[[8, 8, 32, 24]])?;
    assert_eq!(publish(&fixture.root, &next)?, 2);
    assert_eq!(
        read_deployment(&fixture.root, &OrientLimits::default())?.coverage,
        historical
    );
    assert_inventory(
        &fixture,
        &next,
        2,
        vec![binding_digest(None), binding_digest(Some(initial.digest()))],
    )
}

#[test]
fn migrated_mask_inventory_refuses_a_changed_coverage_analysis_anchor() -> Test {
    use fss_core::{BatchId, EvidenceDelta, Plane};

    for fault in ["state", "epoch", "lineage", "later"] {
        let fixture = OpsFixture::build("mask-anchor")?;
        let prior = read_deployment(&fixture.root, &OrientLimits::default())?;
        let mut record = prior
            .coverage
            .first()
            .ok_or("existing watch")?
            .record
            .clone();
        assert!(record.witnesses().next().is_none());
        // A structurally valid, independently addressable record with a single
        // wrong historical coordinate. Its digest and ledger custody still agree.
        record.analysis_digest = ContentDigest::sha256(b"distinct watch analysis");
        match fault {
            "state" => record.basis.state_root = ContentDigest::sha256(b"wrong state"),
            "epoch" => record.basis.privacy_epoch += 1,
            "lineage" => record.basis.site_lineage = "site:other".to_owned(),
            _ => record.basis.commit_sequence = u64::MAX,
        }
        record.validate()?;
        let (_, cx) = write_authority(&fixture.root)?;
        {
            let mut deployment = ReferenceDeployment::open(&fixture.root, SITE, &cx)?;
            let digest = deployment.stage_payload(&record.to_bytes())?;
            deployment.append_batch(
                BatchId::parse("batch:wrong-coverage")?,
                vec![EvidenceDelta {
                    delta_id: "delta:wrong-coverage".into(),
                    family: "coverage_witness".into(),
                    object_id: record.object_id()?,
                    prior_generation: None,
                    new_generation: 1,
                    validity: record.analysed,
                    plane: Plane::Authority,
                    payload_digest: digest,
                    witness_digest: None,
                    operation_id: None,
                }],
                vec![digest, record.import_root],
                &cx,
            )?;
        }
        cx.drain_and_finalize();
        let destination = fixture.dir.join("v2");
        migrate_v1_to_v2(&MigrationRequest::new(&fixture.root, &destination), &|| {
            false
        })?;
        for root in [&fixture.root, &destination] {
            let Err(reason) = read_deployment(root, &OrientLimits::default()) else {
                return Err(format!("accepted changed analysis {fault}").into());
            };
            assert!(
                reason.to_string().contains("privacy basis")
                    || reason.to_string().contains("migrated watch"),
                "{fault}: {reason}"
            );
        }
    }
    Ok(())
}

#[test]
fn mask_inventory_never_extends_migration_admission_to_a_native_republication() -> Test {
    use fss_core::{BatchId, EvidenceDelta, Plane};
    use fss_ledger::{EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger};
    use fss_reference::agent_orient::DeploymentHistory;
    use fss_reference::doctor::DoctorVerdict;
    use fss_reference::migration::MIGRATION_RECEIPT_FILENAME;

    let fixture = OpsFixture::build("mask-replay")?;
    let root = fixture.dir.join("v2");
    migrate_v1_to_v2(&MigrationRequest::new(&fixture.root, &root), &|| false)?;
    let history = || {
        DeploymentHistory::read_decoupled_cancellable(
            &root,
            &OrientLimits::default(),
            DoctorVerdict::AttentionRequired,
            false,
            &|| false,
        )
    };
    let previous = history()?;
    let position = previous.head();
    let observed = previous.snapshot_at(position)?;
    let row = observed.coverage.first().ok_or("coverage")?;
    let probes = std::cell::Cell::new(0_usize);
    previous.snapshot_at_cancellable(position, &|| {
        probes.set(probes.get() + 1);
        false
    })?;
    let count = probes.get();
    eprintln!("RC-T170 replay_checks={count} cancellations=3");
    assert!(count > 2);
    for stop in [1, count / 2, count] {
        probes.set(0);
        assert!(
            previous
                .snapshot_at_cancellable(position, &|| {
                    probes.set(probes.get() + 1);
                    probes.get() >= stop
                })
                .is_err()
        );
    }
    let receipt = root.join(MIGRATION_RECEIPT_FILENAME);
    let parked = fixture.dir.join("withheld-receipt");
    fs::rename(&receipt, &parked)?;
    assert!(read_deployment(&root, &OrientLimits::default()).is_err());
    fs::rename(&parked, &receipt)?;
    assert_eq!(
        history()?.snapshot_at(position)?.coverage,
        observed.coverage
    );
    let mut writer = MerkleEpochLedger::open(
        root.join("ledger"),
        SITE,
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?;
    let batch = writer.prepare_batch(
        BatchId::parse("batch:native-republication")?,
        vec![EvidenceDelta {
            delta_id: "delta:native-republication".into(),
            family: "coverage_witness".into(),
            object_id: row.record.object_id()?,
            prior_generation: Some(1),
            new_generation: 2,
            validity: row.record.analysed,
            plane: Plane::Authority,
            payload_digest: row.payload_digest,
            witness_digest: None,
            operation_id: None,
        }],
        [row.payload_digest],
    )?;
    writer.append_batch(batch)?;
    drop(writer);
    let advanced = history()?;
    assert_eq!(advanced.snapshot_at(position)?.coverage, observed.coverage);
    let Err(reason) = advanced.snapshot_at(advanced.head()) else {
        return Err("native replay inherited the migration receipt".into());
    };
    assert!(reason.to_string().contains("privacy basis"), "{reason}");
    Ok(())
}
