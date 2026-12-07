#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live end-to-end producer/consumer bridge contract connecting:
//!   `fss-object::ObjectManifest` + `EncryptionContextManifest`
//!     -> `fss-object::incident_retrieval::verify_incident_retrieval` (`IncidentRetrievalReceipt`)
//!     -> `IncidentRetrievalReceipt::to_evidence_bundle_v1` (`SCHEMA-EVIDENCE-BUNDLE-001`,
//!        `fss-core::EvidenceBundleV1`, `FSSEVB01` wire + Draft 2020-12 oracle)
//!     -> `EvidenceBundleV1::to_replay_bundle_ref` (`fss-core::hydration::ReplayBundleRef`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    CanonicalEncode, ContentDigest, EvidenceBundleEnvironmentV1, EvidenceBundleError,
    EvidenceBundleReplayV1, EvidenceBundleRetentionStateV1, EvidenceBundleV1, Generation,
    TimestampNs,
};
use fss_object::ObjectManifest;
use fss_object::closure::CustodyLevel;
use fss_object::encryption::{CipherSuite, EncryptionContextManifest};
use fss_object::incident_retrieval::{
    IncidentRetrievalAuthority, IncidentRetrievalStatus, RetrievedObjectRecord,
    verify_incident_retrieval,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn d(label: &str) -> ContentDigest {
    ContentDigest::sha256(label.as_bytes())
}

fn leaf_record(payload: &[u8], custody: CustodyLevel) -> (ContentDigest, RetrievedObjectRecord) {
    let digest = ContentDigest::sha256(payload);
    (
        digest,
        RetrievedObjectRecord {
            digest,
            bytes: payload.to_vec(),
            observed_custody: custody,
            is_manifest: false,
            tombstoned: false,
            indeterminate_remote_state: false,
        },
    )
}

fn manifest_record(
    manifest: &ObjectManifest,
    custody: CustodyLevel,
) -> (ContentDigest, RetrievedObjectRecord) {
    let bytes = manifest.canonical_bytes();
    let digest = manifest.root();
    (
        digest,
        RetrievedObjectRecord {
            digest,
            bytes,
            observed_custody: custody,
            is_manifest: true,
            tombstoned: false,
            indeterminate_remote_state: false,
        },
    )
}

fn sample_env() -> EvidenceBundleEnvironmentV1 {
    EvidenceBundleEnvironmentV1 {
        build_digest: d("bridge:build:v1"),
        config_digest: d("bridge:config:v1"),
        device_registry_digest: d("bridge:devices:v1"),
        model_registry_digest: d("bridge:models:v1"),
    }
}

fn sample_replay(fp: ContentDigest) -> EvidenceBundleReplayV1 {
    EvidenceBundleReplayV1 {
        command: vec![
            "fss-replay".to_owned(),
            "--incident".to_owned(),
            "inc:2026-bridge-007".to_owned(),
        ],
        expected_decision_fingerprint: fp,
        seed: Some(9001),
    }
}

fn validate_against_schema(name: &str, json_text: &str) -> TestResult {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/evidence_bundle.v1.json");
    let tmp_dir = std::env::temp_dir().join(format!(
        "fss-evidence-bundle-bridge-oracle-{}",
        std::process::id()
    ));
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
        "json_instance_validate.py failed ({name}):\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn incident_retrieval_receipt_exports_to_evidence_bundle_v1_and_h4_replay_bundle_ref() -> TestResult
{
    let (c0_digest, c0_rec) = leaf_record(b"ciphertext-gop-0", CustodyLevel::Retrievable);
    let (c1_digest, c1_rec) = leaf_record(b"ciphertext-gop-1", CustodyLevel::Retrievable);
    let (meta_digest, meta_rec) = leaf_record(b"incident-meta-v1", CustodyLevel::Retrievable);

    let seg_manifest = ObjectManifest::new("segment", [c0_digest, c1_digest], None)?;
    let (seg_digest, seg_rec) = manifest_record(&seg_manifest, CustodyLevel::Retrievable);

    let root_manifest = ObjectManifest::new("incident", [seg_digest], Some(meta_digest))?;
    let (root_digest, root_rec) = manifest_record(&root_manifest, CustodyLevel::Retrievable);

    let enc_ctx = EncryptionContextManifest::genesis(
        CipherSuite::ChaCha20Poly1305,
        "kms:site-01:key-v4",
        [0x24; 16],
        vec![c0_digest, c1_digest, meta_digest],
    )?;

    let mut store = BTreeMap::new();
    store.insert(c0_digest, c0_rec);
    store.insert(c1_digest, c1_rec);
    store.insert(meta_digest, meta_rec);
    store.insert(seg_digest, seg_rec);
    store.insert(root_digest, root_rec);

    let auth = IncidentRetrievalAuthority {
        incident_id: "inc:2026-bridge-007".to_owned(),
        principal_id: "owner:primary".to_owned(),
        authority_grant_digest: d("grant:bridge:007"),
        generation: Generation(4),
        allowed_incident_roots: [root_digest].into_iter().collect::<BTreeSet<_>>(),
        required_custody_floor: CustodyLevel::Retrievable,
        max_objects: 64,
        max_bytes: 16 * 1024 * 1024,
    };

    let receipt = verify_incident_retrieval(
        &auth,
        root_digest,
        &store,
        Some(&enc_ctx),
        TimestampNs(1_700_000_123_456),
        || false,
    )?;
    assert_eq!(
        receipt.status,
        IncidentRetrievalStatus::VerifiedRetrievableComplete
    );

    let object_sizes: BTreeMap<ContentDigest, u64> = store
        .iter()
        .map(|(&digest, rec)| (digest, rec.bytes.len() as u64))
        .collect();
    let mut uri_hints = BTreeMap::new();
    uri_hints.insert(
        root_digest,
        "s3://owner-archive/incidents/bridge-007/root.manifest".to_owned(),
    );

    // Export canonical SCHEMA-EVIDENCE-BUNDLE-001 proof bundle!
    let bundle = receipt.to_evidence_bundle_v1(
        "bundle:inc:2026-bridge-007",
        &object_sizes,
        Some(&uri_hints),
        sample_env(),
        sample_replay(receipt.receipt_digest),
    )?;
    assert!(!bundle.grants_effect_authority());
    assert_eq!(bundle.event_root, root_digest);
    assert_eq!(bundle.created_at_ns, 1_700_000_123_456);
    assert_eq!(bundle.objects.len(), 5);
    assert!(
        bundle
            .objects
            .iter()
            .all(|o| o.retention_state == EvidenceBundleRetentionStateV1::Remote)
    );
    assert_eq!(
        bundle
            .objects
            .iter()
            .filter(|o| o.role == "incident_root")
            .count(),
        1
    );

    // Wire FSSEVB01 + JSON + Draft 2020-12 oracle verification!
    let wire = bundle.to_canonical_bytes()?;
    let from_wire = EvidenceBundleV1::from_canonical_bytes(&wire)?;
    assert_eq!(from_wire, bundle);
    let json = bundle.to_canonical_json()?;
    validate_against_schema("incident_export_bundle", &json)?;
    assert_eq!(EvidenceBundleV1::from_json(&json)?, bundle);

    // Bridge seamlessly to H4 ReplayBundleRef & verify decision fingerprint!
    let replay_ref = bundle.to_replay_bundle_ref(2)?;
    bundle.verify_matches_replay_bundle_ref(&replay_ref)?;
    bundle.verify_decision_fingerprint(receipt.receipt_digest)?;

    Ok(())
}

#[test]
fn incident_retrieval_bridge_refuses_tampered_incomplete_local_and_secret_inputs() -> TestResult {
    let (c0_digest, c0_rec) = leaf_record(b"good-chunk-0", CustodyLevel::Retrievable);
    let (c1_digest, mut c1_corrupt) = leaf_record(b"bad-chunk-1", CustodyLevel::Retrievable);
    let root_manifest = ObjectManifest::new("incident", [c0_digest, c1_digest], None)?;
    let (root_digest, root_rec) = manifest_record(&root_manifest, CustodyLevel::Retrievable);

    let auth = IncidentRetrievalAuthority {
        incident_id: "inc:neg-001".to_owned(),
        principal_id: "owner:primary".to_owned(),
        authority_grant_digest: d("grant:neg"),
        generation: Generation(1),
        allowed_incident_roots: [root_digest].into_iter().collect::<BTreeSet<_>>(),
        required_custody_floor: CustodyLevel::Retrievable,
        max_objects: 64,
        max_bytes: 16 * 1024 * 1024,
    };

    // 1. Complete store for valid baseline receipt.
    let mut good_store = BTreeMap::new();
    good_store.insert(root_digest, root_rec.clone());
    good_store.insert(c0_digest, c0_rec.clone());
    good_store.insert(c1_digest, c1_corrupt.clone());
    let good_receipt = verify_incident_retrieval(
        &auth,
        root_digest,
        &good_store,
        None,
        TimestampNs(500),
        || false,
    )?;
    let good_sizes: BTreeMap<ContentDigest, u64> = good_store
        .iter()
        .map(|(&dg, r)| (dg, r.bytes.len() as u64))
        .collect();

    // 2. Tampered receipt digest MUST fail with ChecksumMismatch.
    let mut tampered = good_receipt.clone();
    tampered.receipt_digest = d("forged:receipt:digest");
    assert_eq!(
        tampered.to_evidence_bundle_v1(
            "bundle:tampered",
            &good_sizes,
            None,
            sample_env(),
            sample_replay(d("fp")),
        ),
        Err(EvidenceBundleError::ChecksumMismatch)
    );

    // 3. Partial/corrupt receipt MUST fail with ReplayIntegrityViolation (cannot mint proof bundle).
    c1_corrupt.bytes[0] ^= 0xFF;
    let mut bad_store = BTreeMap::new();
    bad_store.insert(root_digest, root_rec);
    bad_store.insert(c0_digest, c0_rec);
    bad_store.insert(c1_digest, c1_corrupt);
    let partial_receipt = verify_incident_retrieval(
        &auth,
        root_digest,
        &bad_store,
        None,
        TimestampNs(600),
        || false,
    )?;
    assert_eq!(
        partial_receipt.status,
        IncidentRetrievalStatus::PartialCorruptOrMissing
    );
    assert!(matches!(
        partial_receipt.to_evidence_bundle_v1(
            "bundle:partial",
            &good_sizes,
            None,
            sample_env(),
            sample_replay(d("fp")),
        ),
        Err(EvidenceBundleError::ReplayIntegrityViolation(_))
    ));

    // 4. Mismatched total bytes in object_sizes MUST fail.
    let mut wrong_sizes = good_sizes.clone();
    if let Some(sz) = wrong_sizes.get_mut(&c0_digest) {
        *sz += 1;
    }
    assert!(matches!(
        good_receipt.to_evidence_bundle_v1(
            "bundle:wrong-size",
            &wrong_sizes,
            None,
            sample_env(),
            sample_replay(d("fp")),
        ),
        Err(EvidenceBundleError::ReplayIntegrityViolation(_))
    ));

    // 5. Embedded credentials in uri_hints MUST fail with SecretLeakage.
    let mut secret_hints = BTreeMap::new();
    secret_hints.insert(
        root_digest,
        "s3://akid:secretkey@owner-archive/root".to_owned(),
    );
    assert!(matches!(
        good_receipt.to_evidence_bundle_v1(
            "bundle:secret-hint",
            &good_sizes,
            Some(&secret_hints),
            sample_env(),
            sample_replay(d("fp")),
        ),
        Err(EvidenceBundleError::SecretLeakage(_))
    ));

    // 6. Hand-crafted valid-digest receipt claiming VerifiedRetrievableComplete alongside a
    //    non-empty defect list (e.g. corrupt_digests) MUST fail closed.
    let mut dirty_defect_receipt = good_receipt.clone();
    dirty_defect_receipt.corrupt_digests.push(c1_digest);
    dirty_defect_receipt.receipt_digest = dirty_defect_receipt.computed_digest();
    assert!(matches!(
        dirty_defect_receipt.to_evidence_bundle_v1(
            "bundle:dirty-defect",
            &good_sizes,
            None,
            sample_env(),
            sample_replay(d("fp")),
        ),
        Err(EvidenceBundleError::ReplayIntegrityViolation(_))
    ));

    // 7. Hand-crafted valid-digest receipt missing incident_root from verified_objects fails closed.
    let mut missing_root_receipt = good_receipt;
    missing_root_receipt
        .verified_objects
        .retain(|dg| *dg != root_digest);
    missing_root_receipt.verified_bytes -= good_sizes[&root_digest];
    missing_root_receipt.receipt_digest = missing_root_receipt.computed_digest();
    let mut missing_root_sizes = good_sizes;
    missing_root_sizes.remove(&root_digest);
    assert!(matches!(
        missing_root_receipt.to_evidence_bundle_v1(
            "bundle:missing-root",
            &missing_root_sizes,
            None,
            sample_env(),
            sample_replay(d("fp")),
        ),
        Err(EvidenceBundleError::ReplayIntegrityViolation(_))
    ));

    Ok(())
}
