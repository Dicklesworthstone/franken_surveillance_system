#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live end-to-end producer/consumer bridge contract connecting:
//!   `fss-object::ObjectManifest`
//!     -> `SCHEMA-TRANSFER-MANIFEST-001` (`fss-core::TransferManifestV1`, `FSSTMF01` wire + Draft 2020-12 oracle)
//!     -> `fss-object::atp_lifecycle::TransferSpec::from_transfer_manifest_v1`
//!     -> `fss-object::atp_lifecycle::AtpLifecycleCoordinator` (full root-last archive publication)
//!     -> `SCHEMA-TRANSFER-RECEIPT-001` (`fss-core::TransferReceiptV1`, `FSSTRR01` wire + Draft 2020-12 oracle).

use std::collections::BTreeMap;
use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    ContentDigest, EvidenceAnchorRecordV1, TimestampNs, TransferArchiveStateV1,
    TransferManifestError, TransferManifestV1, TransferReceiptStateV1, TransferReceiptV1,
    TransferSemanticStateV1,
};
use fss_object::ObjectManifest;
use fss_object::atp_lifecycle::{
    ArchiveObjectState, AtpLifecycleCoordinator, AuthoritySnapshot, LifecycleEvent, PathState,
    ProofOfRetrievability, TransferSpec,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn d(label: &str) -> ContentDigest {
    ContentDigest::sha256(label.as_bytes())
}

fn validate_against_schema(schema_rel: &str, name: &str, json_text: &str) -> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join(schema_rel);
    let tmp_dir =
        std::env::temp_dir().join(format!("fss-manifest-bridge-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)?;
    let out_file = tmp_dir.join(format!("{name}.json"));
    std::fs::write(&out_file, json_text)?;
    let output = Command::new("python3")
        .arg(&validator)
        .arg(&schema)
        .arg(&out_file)
        .output()?;
    let _ = std::fs::remove_file(&out_file);
    let _ = std::fs::remove_dir(&tmp_dir);
    assert!(
        output.status.success(),
        "json_instance_validate.py failed for {schema_rel} ({name}):\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn object_manifest_to_transfer_manifest_to_atp_coordinator_to_transfer_receipt_end_to_end()
-> TestResult {
    // 1. Construct a real immutable ObjectManifest with 2 data children + 1 typed metadata object.
    let child_a = d("blob:video:gop0");
    let child_b = d("blob:video:gop1");
    let meta = d("blob:metadata:clip0");
    let obj_manifest = ObjectManifest::new("recorded_clip_v1", [child_a, child_b], Some(meta))?;

    let mut child_lengths = BTreeMap::new();
    child_lengths.insert(child_a, 4096);
    child_lengths.insert(child_b, 2048);
    child_lengths.insert(meta, 512);

    let mut repair_groups = BTreeMap::new();
    repair_groups.insert(child_a, "rg-media-0".to_owned());
    repair_groups.insert(child_b, "rg-media-0".to_owned());

    let source_anchor = EvidenceAnchorRecordV1 {
        deployment_id: "dep:site-bridge-01".to_owned(),
        observation_epoch: 9,
        capsule_sequence: 120,
        authority_root: d("anchor:root:bridge").to_text(),
        device_generation: "devgen:cam01:v1".to_owned(),
        stream_generation: "streamgen:cam01:v1".to_owned(),
        schema_epoch: 1,
        policy_epoch: 2,
        adapter_epoch: 1,
        model_generation: None,
        calibration_generation: None,
        graph_generation: None,
        search_generation: None,
        privacy_epoch: Some(4),
    };

    // 2. Project ObjectManifest -> canonical SCHEMA-TRANSFER-MANIFEST-001 (TransferManifestV1).
    let xfer_manifest = obj_manifest.to_transfer_manifest_v1(
        &child_lengths,
        "fixed-4096-v1",
        "raptorq-gf256-v1",
        "aead:chacha20poly1305:epoch-4",
        Some(&repair_groups),
        Some(source_anchor),
    )?;
    assert!(!xfer_manifest.grants_effect_authority());
    assert_eq!(xfer_manifest.total_bytes, 6656);
    assert_eq!(xfer_manifest.children.len(), 3);
    obj_manifest.verify_transfer_manifest_v1(&xfer_manifest)?;

    // Roundtrip FSSTMF01 binary wire and canonical JSON + Draft 2020-12 oracle.
    let manifest_wire = xfer_manifest.to_canonical_bytes()?;
    let manifest_from_wire = TransferManifestV1::from_canonical_bytes(&manifest_wire)?;
    assert_eq!(manifest_from_wire, xfer_manifest);
    let manifest_json = xfer_manifest.to_canonical_json()?;
    validate_against_schema(
        "schemas/transfer_manifest.v1.json",
        "bridge_manifest",
        &manifest_json,
    )?;
    let manifest_from_json = TransferManifestV1::from_json(&manifest_json)?;
    assert_eq!(manifest_from_json, xfer_manifest);
    obj_manifest.verify_transfer_manifest_v1(&manifest_from_json)?;

    // 3. Drive real AtpLifecycleCoordinator directly from the verified TransferManifestV1.
    let contract_basis = d("contract:basis:bridge:001");
    let spec = TransferSpec::from_transfer_manifest_v1(
        &manifest_from_wire,
        1,
        "node:edge-site01",
        "archive:vault-us-west",
        7001,
        contract_basis,
        3,
        10,
        true,
        2,
        128,
    )?;
    let auth = AuthoritySnapshot {
        contract_basis_digest: contract_basis,
        authority_generation: 3,
        privacy_epoch: 4,
        capability_active: true,
        privacy_active: true,
        destination_authorized: true,
        max_bytes_budget: 1_000_000,
        max_ops_budget: 1000,
    };

    let mut coord = AtpLifecycleCoordinator::new(spec.clone(), auth)?;
    coord.apply_event(
        10,
        TimestampNs(100),
        LifecycleEvent::Reserve {
            reserved_bytes: 16_384,
            reserved_ops: 64,
        },
        0,
        1,
    )?;
    coord.apply_event(
        10,
        TimestampNs(110),
        LifecycleEvent::VerifyManifest {
            manifest_root: obj_manifest.root(),
        },
        0,
        1,
    )?;
    coord.apply_event(
        10,
        TimestampNs(120),
        LifecycleEvent::OfferGraph {
            offered_bytes: xfer_manifest.total_bytes,
            offered_objects: xfer_manifest.children.len() as u64,
        },
        0,
        1,
    )?;
    coord.apply_event(10, TimestampNs(130), LifecycleEvent::BeginReceiving, 0, 1)?;
    coord.apply_event(
        10,
        TimestampNs(140),
        LifecycleEvent::PathDiscover {
            path_id: "lan-0".to_owned(),
            failure_domain: "fd-a".to_owned(),
        },
        0,
        1,
    )?;
    for (idx, to) in [PathState::Candidate, PathState::Probing, PathState::Active]
        .into_iter()
        .enumerate()
    {
        coord.apply_event(
            10,
            TimestampNs(150 + idx as i128 * 10),
            LifecycleEvent::PathTransition {
                path_id: "lan-0".to_owned(),
                to,
                reason: "ready".to_owned(),
            },
            0,
            1,
        )?;
    }

    // Track exact publication order to verify root-last against TransferManifestV1!
    let mut published_order: Vec<String> = Vec::new();
    let mut ts = 190_i128;
    for (digest, bytes) in spec.expected_children.clone() {
        ts += 10;
        coord.apply_event(
            10,
            TimestampNs(ts),
            LifecycleEvent::DeliverChild {
                path_id: "lan-0".to_owned(),
                child_digest: digest,
                bytes,
                reused_existing: false,
            },
            bytes,
            1,
        )?;
        ts += 10;
        coord.apply_event(
            10,
            TimestampNs(ts),
            LifecycleEvent::VerifyChild {
                child_digest: digest,
                verified_bytes: bytes,
            },
            0,
            1,
        )?;
        for st in [
            ArchiveObjectState::LocalDurable,
            ArchiveObjectState::RemoteStaged,
            ArchiveObjectState::RemoteChildrenVerified,
        ] {
            ts += 5;
            coord.apply_event(
                10,
                TimestampNs(ts),
                LifecycleEvent::AdvanceChildArchiveState {
                    child_digest: digest,
                    to: st,
                },
                0,
                1,
            )?;
        }
        published_order.push(digest.to_text());
    }

    coord.apply_event(10, TimestampNs(ts + 10), LifecycleEvent::MarkStaged, 0, 1)?;
    coord.apply_event(
        10,
        TimestampNs(ts + 20),
        LifecycleEvent::MarkChildrenVerified,
        0,
        1,
    )?;
    coord.apply_event(10, TimestampNs(ts + 30), LifecycleEvent::CloseGraph, 0, 1)?;
    coord.apply_event(
        10,
        TimestampNs(ts + 40),
        LifecycleEvent::SatisfyDurability {
            failure_domains: vec!["fd-a".to_owned(), "fd-b".to_owned()],
        },
        0,
        1,
    )?;
    coord.apply_event(
        10,
        TimestampNs(ts + 50),
        LifecycleEvent::MarkExposureReady { policy_epoch: 4 },
        0,
        1,
    )?;
    coord.apply_event(
        10,
        TimestampNs(ts + 60),
        LifecycleEvent::CommitRoot {
            root_digest: obj_manifest.root(),
            commit_anchor: d("ledger:commit:bridge"),
        },
        0,
        1,
    )?;
    coord.apply_event(
        10,
        TimestampNs(ts + 70),
        LifecycleEvent::PublishArchiveRoot {
            root_digest: obj_manifest.root(),
            provider_tuple: "s3://owner-archive/bridge/gen-1".to_owned(),
        },
        0,
        1,
    )?;
    published_order.push(xfer_manifest.root_id.clone());

    // Prove observed publication sequence strictly obeyed TransferManifestV1's root-last rule!
    let pub_refs: Vec<&str> = published_order.iter().map(String::as_str).collect();
    xfer_manifest.verify_root_last_order(&pub_refs)?;

    coord.apply_event(
        10,
        TimestampNs(ts + 80),
        LifecycleEvent::QualifyReplicas {
            failure_domains: vec!["fd-a".to_owned(), "fd-b".to_owned()],
        },
        0,
        1,
    )?;
    coord.apply_event(
        10,
        TimestampNs(ts + 90),
        LifecycleEvent::VerifyRetrievability {
            proof: ProofOfRetrievability {
                sample_id: "por:bridge:1".to_owned(),
                root_digest: obj_manifest.root(),
                replica_generation: 1,
                failure_domain: "fd-b".to_owned(),
                observed_digest: obj_manifest.root(),
                sampled_bytes: xfer_manifest.total_bytes,
                sampled_at: TimestampNs(ts + 85),
            },
        },
        0,
        1,
    )?;
    coord.apply_event(
        10,
        TimestampNs(ts + 100),
        LifecycleEvent::CompleteArchive,
        0,
        1,
    )?;
    let pre_digest = coord.build_receipt(true)?.receipt_digest;
    coord.apply_event(
        10,
        TimestampNs(ts + 110),
        LifecycleEvent::SealReceipt {
            receipt_digest: pre_digest,
        },
        0,
        1,
    )?;

    // 4. Project coordinator -> SCHEMA-TRANSFER-RECEIPT-001 (TransferReceiptV1) and cross-check!
    let xfer_receipt = coord.to_transfer_receipt_v1(true, None)?;
    assert!(!xfer_receipt.grants_effect_authority());
    assert_eq!(xfer_receipt.root_digest.to_text(), xfer_manifest.root_id);
    assert_eq!(xfer_receipt.bytes, xfer_manifest.total_bytes);
    assert_eq!(xfer_receipt.objects, xfer_manifest.children.len() as u64);
    assert_eq!(xfer_receipt.state, TransferReceiptStateV1::Complete);
    assert_eq!(
        xfer_receipt.semantic_state,
        Some(TransferSemanticStateV1::ReceiptSealed)
    );
    assert_eq!(
        xfer_receipt.archive_state,
        Some(TransferArchiveStateV1::Complete)
    );
    let receipt_wire = xfer_receipt.to_canonical_bytes()?;
    assert_eq!(
        TransferReceiptV1::from_canonical_bytes(&receipt_wire)?,
        xfer_receipt
    );
    validate_against_schema(
        "schemas/transfer_receipt.v1.json",
        "bridge_receipt",
        &xfer_receipt.to_canonical_json()?,
    )?;

    Ok(())
}

#[test]
fn object_manifest_bridge_refuses_missing_lengths_tampered_closure_and_role_drift() -> TestResult {
    let child_a = d("blob:neg:a");
    let meta = d("blob:neg:meta");
    let obj_manifest = ObjectManifest::new("neg_clip_v1", [child_a], Some(meta))?;

    // Missing child length fails closed.
    let mut partial_lengths = BTreeMap::new();
    partial_lengths.insert(child_a, 1024);
    assert!(matches!(
        obj_manifest.to_transfer_manifest_v1(
            &partial_lengths,
            "fixed-1024",
            "none",
            "aead:v1",
            None,
            None,
        ),
        Err(TransferManifestError::RootLastViolation(_))
    ));

    // Undeclared repair group key fails closed.
    let mut full_lengths = partial_lengths;
    full_lengths.insert(meta, 256);
    let mut bad_groups = BTreeMap::new();
    bad_groups.insert(d("blob:undeclared"), "rg-rogue".to_owned());
    assert!(matches!(
        obj_manifest.to_transfer_manifest_v1(
            &full_lengths,
            "fixed-1024",
            "none",
            "aead:v1",
            Some(&bad_groups),
            None,
        ),
        Err(TransferManifestError::MalformedPayload(_))
    ));

    let valid = obj_manifest.to_transfer_manifest_v1(
        &full_lengths,
        "fixed-1024",
        "none",
        "aead:v1",
        None,
        None,
    )?;

    // Tampered role on metadata child fails verify_transfer_manifest_v1 even if resealed!
    let mut wrong_role = valid.clone();
    for ch in &mut wrong_role.children {
        if ch.id == meta.to_text() {
            ch.role = "child".to_owned();
        }
    }
    let wrong_role = wrong_role.sealed_closure()?;
    assert!(matches!(
        obj_manifest.verify_transfer_manifest_v1(&wrong_role),
        Err(TransferManifestError::CompatibilityViolation(_))
    ));

    // Tampered closureDigest fails TransferSpec::from_transfer_manifest_v1 fail-closed!
    let mut forged = valid;
    forged.closure_digest = d("forged:closure:bridge").to_text();
    assert!(
        TransferSpec::from_transfer_manifest_v1(
            &forged,
            1,
            "sender",
            "receiver",
            1,
            d("basis"),
            1,
            1,
            false,
            1,
            32,
        )
        .is_err()
    );

    // Empty-children manifest is valid as TransferManifestV1, yet rejected fast before
    // pre-allocation by TransferSpec::from_transfer_manifest_v1 (requires >= 1 child).
    let empty_obj = ObjectManifest::new("empty_bridge_v1", [], None)?;
    let empty_tm = empty_obj.to_transfer_manifest_v1(
        &BTreeMap::new(),
        "none",
        "none",
        "aead:v1",
        None,
        None,
    )?;
    empty_obj.verify_transfer_manifest_v1(&empty_tm)?;
    assert!(
        TransferSpec::from_transfer_manifest_v1(
            &empty_tm,
            1,
            "sender",
            "receiver",
            1,
            d("basis"),
            1,
            1,
            false,
            1,
            32,
        )
        .is_err()
    );

    Ok(())
}
