#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Deterministic contract, wire (`FSSTRR01`), canonical JSON v1, all-18 top-level states,
//! all-14 semantic states, all-18 archive states, all-7 path states, every-byte wire tamper,
//! non-canonical decode, non-collapse invariant enforcement, all-10 missing required fields,
//! unknown keys on root & all nested objects, nullability discrimination, replay distinction
//! preservation & monotonic progression, seeded property round-trip, and Draft 2020-12 JSON
//! Schema oracle test suite for `SCHEMA-TRANSFER-RECEIPT-001` (`fss.transfer_receipt.v1`).

use std::collections::BTreeMap;
use std::error::Error;
use std::path::Path;
use std::process::Command;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, MAX_TRANSFER_RECEIPT_WIRE_BYTES, RecoveryClass, Sha256Hasher,
    TRANSFER_RECEIPT_FORMAT_VERSION, TRANSFER_RECEIPT_WIRE_MAGIC, TransferArchiveStateV1,
    TransferCountersV1, TransferPathStateEntryV1, TransferPathStateV1, TransferReceiptError,
    TransferReceiptStateV1, TransferReceiptV1, TransferReconciliationObligationV1,
    TransferRepairV1, TransferSemanticStateV1, TransferVerificationV1,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct SeededRng(u64);

impl SeededRng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_digest(&mut self, tag: &str) -> ContentDigest {
        let mut buf = Vec::with_capacity(tag.len() + 16);
        buf.extend_from_slice(tag.as_bytes());
        buf.extend_from_slice(&self.next_u64().to_be_bytes());
        buf.extend_from_slice(&self.next_u64().to_be_bytes());
        ContentDigest::sha256(&buf)
    }
}

fn d(label: &str) -> ContentDigest {
    ContentDigest::sha256(label.as_bytes())
}

fn full_archive_complete_receipt() -> TransferReceiptV1 {
    let mut timestamps = BTreeMap::new();
    timestamps.insert("firstEventNs".to_owned(), 1_700_000_000_000_000_100);
    timestamps.insert("lastEventNs".to_owned(), 1_700_000_000_000_000_900);

    TransferReceiptV1 {
        transfer_id: format!("xfer:{}", d("xfer:full:001")),
        root_digest: d("manifest:root:001"),
        state: TransferReceiptStateV1::Complete,
        semantic_state: Some(TransferSemanticStateV1::ReceiptSealed),
        archive_state: Some(TransferArchiveStateV1::Complete),
        path_states: Some(vec![
            TransferPathStateEntryV1 {
                path_id: "lan-primary".to_owned(),
                state: TransferPathStateV1::Closed,
                live_work: 0,
            },
            TransferPathStateEntryV1 {
                path_id: "wan-backup".to_owned(),
                state: TransferPathStateV1::Draining,
                live_work: 2,
            },
        ]),
        publication_fence: Some(42),
        contract_basis_digest: Some(d("contract:basis:001")),
        counters: Some(TransferCountersV1 {
            offered_bytes: 8192,
            received_bytes: 8192,
            verified_bytes: 8192,
            committed_bytes: 8192,
            reused_bytes: 2048,
            offered_objects: 4,
            verified_objects: 4,
            committed_objects: 4,
        }),
        provider_tuple: Some("s3://owner-archive/site01/gen-1".to_owned()),
        proof_of_retrievability: Some(d("por:sample:001")),
        reconciliation_obligation: None,
        source: "node:edge-site01".to_owned(),
        destination: "archive:vault-us-west".to_owned(),
        bytes: 8192,
        objects: 4,
        paths: Some(vec!["lan-primary".to_owned(), "wan-backup".to_owned()]),
        repair: Some(TransferRepairV1 {
            symbols_used: Some(3),
            post_repair_digest: Some(d("manifest:root:001")),
        }),
        verification: TransferVerificationV1 {
            manifest: true,
            objects: true,
            closure: true,
            root: true,
            retrievability: Some(true),
        },
        timestamps,
        journal_digest: Some(d("journal:head:001")),
        error_id: None,
    }
}

fn minimal_required_only_receipt() -> TransferReceiptV1 {
    let mut timestamps = BTreeMap::new();
    timestamps.insert("plannedNs".to_owned(), 100);
    TransferReceiptV1 {
        transfer_id: "xfer:minimal-001".to_owned(),
        root_digest: d("manifest:minimal"),
        state: TransferReceiptStateV1::Planned,
        semantic_state: None,
        archive_state: None,
        path_states: None,
        publication_fence: None,
        contract_basis_digest: None,
        counters: None,
        provider_tuple: None,
        proof_of_retrievability: None,
        reconciliation_obligation: None,
        source: "edge-a".to_owned(),
        destination: "vault-b".to_owned(),
        bytes: 0,
        objects: 0,
        paths: None,
        repair: None,
        verification: TransferVerificationV1 {
            manifest: false,
            objects: false,
            closure: false,
            root: false,
            retrievability: None,
        },
        timestamps,
        journal_digest: None,
        error_id: None,
    }
}

#[test]
fn transfer_receipt_v1_roundtrips_wire_json_and_all_registered_enums() -> TestResult {
    assert_eq!(TransferReceiptV1::SCHEMA, "fss.transfer_receipt.v1");
    assert_eq!(
        TransferReceiptV1::DIGEST_DOMAIN,
        "fss.transfer_receipt.record.v1"
    );

    let full = full_archive_complete_receipt();
    assert!(!full.grants_effect_authority());

    let wire = full.to_canonical_bytes()?;
    assert_eq!(&wire[..8], &TRANSFER_RECEIPT_WIRE_MAGIC);
    let ver: [u8; 4] = wire[8..12].try_into()?;
    assert_eq!(u32::from_be_bytes(ver), TRANSFER_RECEIPT_FORMAT_VERSION);
    let from_wire = TransferReceiptV1::from_canonical_bytes(&wire)?;
    assert_eq!(from_wire, full);
    assert_eq!(from_wire.receipt_digest()?, full.receipt_digest()?);

    let json_a = full.to_canonical_json()?;
    let json_b = full.to_canonical_json()?;
    assert_eq!(json_a, json_b);
    let from_json = TransferReceiptV1::from_json(&json_a)?;
    assert_eq!(from_json, full);
    assert_eq!(from_json.to_canonical_bytes()?, wire);

    // Exhaustive round-trip over all 18 top-level states, 14 semantic states, 18 archive states,
    // and 7 path states.
    let all_states = [
        TransferReceiptStateV1::Planned,
        TransferReceiptStateV1::Reserved,
        TransferReceiptStateV1::ManifestVerified,
        TransferReceiptStateV1::Fetching,
        TransferReceiptStateV1::Staged,
        TransferReceiptStateV1::ObjectVerified,
        TransferReceiptStateV1::GraphClosed,
        TransferReceiptStateV1::ExposureReady,
        TransferReceiptStateV1::RootPublished,
        TransferReceiptStateV1::ReplicaQualified,
        TransferReceiptStateV1::RetrievabilityVerified,
        TransferReceiptStateV1::Complete,
        TransferReceiptStateV1::Scrubbed,
        TransferReceiptStateV1::Retired,
        TransferReceiptStateV1::Quarantined,
        TransferReceiptStateV1::Cancelled,
        TransferReceiptStateV1::Failed,
        TransferReceiptStateV1::Indeterminate,
    ];
    for st in all_states {
        assert_eq!(TransferReceiptStateV1::parse(st.as_str()), Some(st));
    }
    let all_semantic = [
        TransferSemanticStateV1::Proposed,
        TransferSemanticStateV1::Reserved,
        TransferSemanticStateV1::Offered,
        TransferSemanticStateV1::Receiving,
        TransferSemanticStateV1::ChildrenVerified,
        TransferSemanticStateV1::GraphClosed,
        TransferSemanticStateV1::DurabilitySatisfied,
        TransferSemanticStateV1::RootCommitted,
        TransferSemanticStateV1::ReceiptSealed,
        TransferSemanticStateV1::Rejected,
        TransferSemanticStateV1::Aborted,
        TransferSemanticStateV1::Quarantined,
        TransferSemanticStateV1::Indeterminate,
        TransferSemanticStateV1::Superseded,
    ];
    for s in all_semantic {
        assert_eq!(TransferSemanticStateV1::parse(s.as_str()), Some(s));
    }
    let all_archive = [
        TransferArchiveStateV1::Planned,
        TransferArchiveStateV1::Reserved,
        TransferArchiveStateV1::ManifestVerified,
        TransferArchiveStateV1::Fetching,
        TransferArchiveStateV1::Staged,
        TransferArchiveStateV1::ObjectVerified,
        TransferArchiveStateV1::GraphClosed,
        TransferArchiveStateV1::ExposureReady,
        TransferArchiveStateV1::RootPublished,
        TransferArchiveStateV1::ReplicaQualified,
        TransferArchiveStateV1::RetrievabilityVerified,
        TransferArchiveStateV1::Complete,
        TransferArchiveStateV1::Scrubbed,
        TransferArchiveStateV1::Retired,
        TransferArchiveStateV1::Quarantined,
        TransferArchiveStateV1::Cancelled,
        TransferArchiveStateV1::Failed,
        TransferArchiveStateV1::Indeterminate,
    ];
    for a in all_archive {
        assert_eq!(TransferArchiveStateV1::parse(a.as_str()), Some(a));
    }
    let all_paths = [
        TransferPathStateV1::Discover,
        TransferPathStateV1::Candidate,
        TransferPathStateV1::Probing,
        TransferPathStateV1::Active,
        TransferPathStateV1::Suspect,
        TransferPathStateV1::Draining,
        TransferPathStateV1::Closed,
    ];
    for p in all_paths {
        assert_eq!(TransferPathStateV1::parse(p.as_str()), Some(p));
    }

    // Minimal required-only receipt roundtrips cleanly without emitting non-nullable optionals.
    let min = minimal_required_only_receipt();
    let min_json = min.to_canonical_json()?;
    assert!(!min_json.contains("\"archiveState\""));
    assert!(!min_json.contains("\"semanticState\""));
    assert!(!min_json.contains("\"providerTuple\""));
    assert_eq!(TransferReceiptV1::from_json(&min_json)?, min);
    assert_eq!(
        TransferReceiptV1::from_canonical_bytes(&min.to_canonical_bytes()?)?,
        min
    );

    Ok(())
}

#[test]
fn transfer_receipt_v1_rejects_every_wire_byte_tamper_and_non_canonical_decode() -> TestResult {
    let receipt = full_archive_complete_receipt();
    let wire = receipt.to_canonical_bytes()?;

    // Every single byte flip in FSSTRR01 envelope MUST fail closed.
    for idx in 0..wire.len() {
        let mut tampered = wire.clone();
        tampered[idx] ^= 0x01;
        assert!(
            TransferReceiptV1::from_canonical_bytes(&tampered).is_err(),
            "flipping byte {idx} of {} MUST fail",
            wire.len()
        );
    }

    for cut in [0, 1, 8, 12, 16, 47, wire.len() - 1] {
        assert_eq!(
            TransferReceiptV1::from_canonical_bytes(&wire[..cut]),
            Err(TransferReceiptError::Truncated)
        );
    }
    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert_eq!(
        TransferReceiptV1::from_canonical_bytes(&trailing),
        Err(TransferReceiptError::TrailingBytes)
    );

    let mut bad_magic = wire.clone();
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    assert_eq!(
        TransferReceiptV1::from_canonical_bytes(&bad_magic),
        Err(TransferReceiptError::BadMagic(*b"BADMAGIC"))
    );

    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&99u32.to_be_bytes());
    assert_eq!(
        TransferReceiptV1::from_canonical_bytes(&bad_ver),
        Err(TransferReceiptError::UnsupportedVersion(99))
    );

    let mut bad_sum = wire.clone();
    let last = bad_sum.len() - 1;
    bad_sum[last] ^= 0xFF;
    let sum_err = TransferReceiptV1::from_canonical_bytes(&bad_sum)
        .err()
        .ok_or("checksum flip must fail")?;
    assert_eq!(sum_err, TransferReceiptError::ChecksumMismatch);
    assert_eq!(sum_err.error_id(), "ERR-NEG-CHECKSUM-MISMATCH-001");

    let body_end = wire.len() - 32;
    let mut h = Sha256Hasher::new();
    h.update(TransferReceiptV1::SCHEMA.as_bytes());
    h.update(&[0]);
    h.update(&wire[..body_end]);
    assert_eq!(&wire[body_end..], &h.finalize()?);

    let huge = vec![0u8; MAX_TRANSFER_RECEIPT_WIRE_BYTES + 1];
    assert_eq!(
        TransferReceiptV1::from_canonical_bytes(&huge)
            .err()
            .map(|e| e.error_id()),
        Some("ERR-SCHEMA-UNSUPPORTED-001")
    );

    // Direct CanonicalDecode on closed path with nonzero liveWork MUST fail!
    let mut enc_path = CanonicalEncoder::new();
    enc_path.text("p0");
    TransferPathStateV1::Closed.encode_canonical(&mut enc_path);
    enc_path.u64(5);
    let raw_path = enc_path.finish();
    let mut dec_path = CanonicalDecoder::new(&raw_path);
    assert_eq!(
        TransferPathStateEntryV1::decode_canonical(&mut dec_path),
        Err(ContractError::InvalidIdentifier)
    );

    // Direct CanonicalDecode on non-canonical unsorted timestamps MUST fail!
    let mut enc_ver = CanonicalEncoder::new();
    enc_ver.bool(false); // manifest
    enc_ver.bool(true); // objects without manifest -> invalid!
    enc_ver.bool(false);
    enc_ver.bool(false);
    enc_ver.bool(false);
    let raw_ver = enc_ver.finish();
    let mut dec_ver = CanonicalDecoder::new(&raw_ver);
    assert_eq!(
        TransferVerificationV1::decode_canonical(&mut dec_ver),
        Err(ContractError::InvalidIdentifier)
    );

    // Checksum-valid FSSTRR01 wire envelope with wrong schema MUST preserve SchemaMismatch
    // (ERR-SCHEMA-UNSUPPORTED-001) rather than flattening to ContractError.
    let mut bad_schema_enc = CanonicalEncoder::new();
    bad_schema_enc.text("fss.transfer_receipt.v99");
    let bad_schema_payload = bad_schema_enc.finish();
    let mut bad_schema_wire = Vec::new();
    bad_schema_wire.extend_from_slice(&TRANSFER_RECEIPT_WIRE_MAGIC);
    bad_schema_wire.extend_from_slice(&TRANSFER_RECEIPT_FORMAT_VERSION.to_be_bytes());
    bad_schema_wire.extend_from_slice(&(bad_schema_payload.len() as u32).to_be_bytes());
    bad_schema_wire.extend_from_slice(&bad_schema_payload);
    let mut h_schema = Sha256Hasher::new();
    h_schema.update(TransferReceiptV1::SCHEMA.as_bytes());
    h_schema.update(&[0]);
    h_schema.update(&bad_schema_wire);
    bad_schema_wire.extend_from_slice(&h_schema.finalize()?);
    let wire_schema_err = TransferReceiptV1::from_canonical_bytes(&bad_schema_wire)
        .err()
        .ok_or("wire schema mismatch must fail")?;
    assert_eq!(
        wire_schema_err,
        TransferReceiptError::SchemaMismatch {
            expected: TransferReceiptV1::SCHEMA,
            observed: "fss.transfer_receipt.v99".to_owned(),
        }
    );
    assert_eq!(wire_schema_err.error_id(), "ERR-SCHEMA-UNSUPPORTED-001");

    // Checksum-valid FSSTRR01 wire envelope with a non-collapse violation (state=complete while
    // verification.root=false) MUST preserve NonCollapseViolation (ERR-PUBLICATION-PARTIAL-001).
    let mut bad_nc = minimal_required_only_receipt();
    bad_nc.state = TransferReceiptStateV1::Complete;
    let bad_nc_payload = bad_nc.canonical_bytes();
    let mut bad_nc_wire = Vec::new();
    bad_nc_wire.extend_from_slice(&TRANSFER_RECEIPT_WIRE_MAGIC);
    bad_nc_wire.extend_from_slice(&TRANSFER_RECEIPT_FORMAT_VERSION.to_be_bytes());
    bad_nc_wire.extend_from_slice(&(bad_nc_payload.len() as u32).to_be_bytes());
    bad_nc_wire.extend_from_slice(&bad_nc_payload);
    let mut h_nc = Sha256Hasher::new();
    h_nc.update(TransferReceiptV1::SCHEMA.as_bytes());
    h_nc.update(&[0]);
    h_nc.update(&bad_nc_wire);
    bad_nc_wire.extend_from_slice(&h_nc.finalize()?);
    let wire_nc_err = TransferReceiptV1::from_canonical_bytes(&bad_nc_wire)
        .err()
        .ok_or("wire non-collapse violation must fail")?;
    assert!(matches!(
        wire_nc_err,
        TransferReceiptError::NonCollapseViolation(_)
    ));
    assert_eq!(wire_nc_err.error_id(), "ERR-PUBLICATION-PARTIAL-001");

    Ok(())
}

#[test]
fn transfer_receipt_v1_enforces_non_collapse_and_compatibility_rules() -> TestResult {
    let base = full_archive_complete_receipt();
    base.verify_preserved_distinctions(&base)?;

    // 1. Non-collapse rule violations MUST fail with ERR-PUBLICATION-PARTIAL-001.
    type ReceiptMutator = fn(&mut TransferReceiptV1);
    let non_collapse_cases: [(&str, ReceiptMutator); 14] = [
        ("closed_path_with_live_work", |r| {
            if let Some(ps) = &mut r.path_states {
                ps[0].live_work = 1;
            }
        }),
        ("objects_verified_without_manifest", |r| {
            r.state = TransferReceiptStateV1::ObjectVerified;
            r.semantic_state = Some(TransferSemanticStateV1::ChildrenVerified);
            r.archive_state = None;
            r.proof_of_retrievability = None;
            r.verification = TransferVerificationV1 {
                manifest: false,
                objects: true,
                closure: false,
                root: false,
                retrievability: None,
            };
        }),
        ("closure_verified_without_objects", |r| {
            r.state = TransferReceiptStateV1::GraphClosed;
            r.semantic_state = Some(TransferSemanticStateV1::GraphClosed);
            r.archive_state = None;
            r.proof_of_retrievability = None;
            r.verification = TransferVerificationV1 {
                manifest: true,
                objects: false,
                closure: true,
                root: false,
                retrievability: None,
            };
        }),
        ("root_verified_without_closure", |r| {
            r.verification.closure = false;
        }),
        ("retrievability_without_proof", |r| {
            r.proof_of_retrievability = None;
        }),
        ("archive_complete_with_retrievability_false", |r| {
            r.verification.retrievability = Some(false);
        }),
        ("root_published_state_with_root_false", |r| {
            r.state = TransferReceiptStateV1::RootPublished;
            r.semantic_state = Some(TransferSemanticStateV1::RootCommitted);
            r.archive_state = None;
            r.proof_of_retrievability = None;
            r.verification = TransferVerificationV1 {
                manifest: true,
                objects: true,
                closure: true,
                root: false,
                retrievability: None,
            };
        }),
        ("manifest_verified_state_without_manifest_bit", |r| {
            r.state = TransferReceiptStateV1::ManifestVerified;
            r.semantic_state = Some(TransferSemanticStateV1::Offered);
            r.archive_state = Some(TransferArchiveStateV1::ManifestVerified);
            r.proof_of_retrievability = None;
            r.verification = TransferVerificationV1 {
                manifest: false,
                objects: false,
                closure: false,
                root: false,
                retrievability: Some(false),
            };
        }),
        ("object_verified_state_without_objects_bit", |r| {
            r.state = TransferReceiptStateV1::ObjectVerified;
            r.semantic_state = Some(TransferSemanticStateV1::ChildrenVerified);
            r.archive_state = Some(TransferArchiveStateV1::ObjectVerified);
            r.proof_of_retrievability = None;
            r.verification = TransferVerificationV1 {
                manifest: true,
                objects: false,
                closure: false,
                root: false,
                retrievability: Some(false),
            };
        }),
        ("graph_closed_state_without_closure_bit", |r| {
            r.state = TransferReceiptStateV1::GraphClosed;
            r.semantic_state = Some(TransferSemanticStateV1::GraphClosed);
            r.archive_state = Some(TransferArchiveStateV1::GraphClosed);
            r.proof_of_retrievability = None;
            r.verification = TransferVerificationV1 {
                manifest: true,
                objects: true,
                closure: false,
                root: false,
                retrievability: Some(false),
            };
        }),
        ("quarantined_state_claiming_verified_objects", |r| {
            r.state = TransferReceiptStateV1::Quarantined;
            r.archive_state = Some(TransferArchiveStateV1::Quarantined);
            r.verification = TransferVerificationV1 {
                manifest: true,
                objects: true,
                closure: false,
                root: false,
                retrievability: Some(false),
            };
        }),
        ("quarantined_archive_disguised_as_complete", |r| {
            r.state = TransferReceiptStateV1::Complete;
            r.archive_state = Some(TransferArchiveStateV1::Quarantined);
            r.verification = TransferVerificationV1 {
                manifest: true,
                objects: false,
                closure: false,
                root: false,
                retrievability: Some(false),
            };
        }),
        ("committed_bytes_exceeds_verified_bytes", |r| {
            if let Some(c) = &mut r.counters {
                c.committed_bytes = c.verified_bytes + 1;
            }
        }),
        ("obligation_fence_mismatch", |r| {
            r.reconciliation_obligation = Some(TransferReconciliationObligationV1 {
                obligation_id: "ob:fence-mismatch".to_owned(),
                fence: 99,
                reason: "fence_drift".to_owned(),
            });
        }),
    ];
    for (name, mutate) in non_collapse_cases {
        let mut bad = base.clone();
        mutate(&mut bad);
        let err = bad
            .validate()
            .err()
            .ok_or(format!("case '{name}' must fail non-collapse validation"))?;
        assert!(
            matches!(err, TransferReceiptError::NonCollapseViolation(_)),
            "{name}: got {err:?}"
        );
        assert_eq!(err.error_id(), "ERR-PUBLICATION-PARTIAL-001", "{name}");
    }

    // 2. Monotonic progression allows legitimate forward movement and refuses regressions /
    //    terminal state rewrites / dropped obligations.
    let mut staged = base.clone();
    staged.state = TransferReceiptStateV1::GraphClosed;
    staged.semantic_state = Some(TransferSemanticStateV1::GraphClosed);
    staged.archive_state = Some(TransferArchiveStateV1::GraphClosed);
    staged.proof_of_retrievability = None;
    staged.verification = TransferVerificationV1 {
        manifest: true,
        objects: true,
        closure: true,
        root: false,
        retrievability: Some(false),
    };
    staged.publication_fence = Some(41);
    base.verify_monotonic_progression(&staged)?;

    // Regressed or dropped fence MUST fail with RebaseRequired.
    let mut regressed_fence = base.clone();
    regressed_fence.publication_fence = Some(40);
    let fence_err = regressed_fence
        .verify_monotonic_progression(&staged)
        .err()
        .ok_or("regressed fence must fail")?;
    assert_eq!(fence_err.recovery_class(), RecoveryClass::RebaseRequired);

    let mut dropped_fence = base.clone();
    dropped_fence.publication_fence = None;
    let drop_err = dropped_fence
        .verify_monotonic_progression(&staged)
        .err()
        .ok_or("dropped fence must fail")?;
    assert_eq!(drop_err.recovery_class(), RecoveryClass::RebaseRequired);

    // Post-scrub quarantined archive receipt preserves historical proofOfRetrievability while
    // revoking active verification bits (`objects/closure/root=false`, `retrievability=false`).
    let mut post_scrub_quarantined = base.clone();
    post_scrub_quarantined.state = TransferReceiptStateV1::Quarantined;
    post_scrub_quarantined.semantic_state = Some(TransferSemanticStateV1::ReceiptSealed);
    post_scrub_quarantined.archive_state = Some(TransferArchiveStateV1::Quarantined);
    post_scrub_quarantined.verification = TransferVerificationV1 {
        manifest: true,
        objects: false,
        closure: false,
        root: false,
        retrievability: Some(false),
    };
    post_scrub_quarantined.validate()?;
    assert_eq!(
        TransferReceiptV1::from_canonical_bytes(&post_scrub_quarantined.to_canonical_bytes()?)?,
        post_scrub_quarantined
    );
    assert_eq!(
        TransferReceiptV1::from_json(&post_scrub_quarantined.to_canonical_json()?)?,
        post_scrub_quarantined
    );
    // Once quarantined, it cannot silently transition back to Complete.
    assert!(
        base.verify_monotonic_progression(&post_scrub_quarantined)
            .is_err()
    );

    // Backward progression along the forward ladder (Complete -> GraphClosed) MUST fail!
    let back_err = staged
        .verify_monotonic_progression(&base)
        .err()
        .ok_or("backward phase regression must fail")?;
    assert_eq!(back_err.recovery_class(), RecoveryClass::RebaseRequired);

    // Post-publish cancellation (Complete -> Cancelled) MUST fail!
    let mut cancelled_after_complete = base.clone();
    cancelled_after_complete.state = TransferReceiptStateV1::Cancelled;
    cancelled_after_complete.semantic_state = Some(TransferSemanticStateV1::Aborted);
    cancelled_after_complete.archive_state = Some(TransferArchiveStateV1::Cancelled);
    let cancel_err = cancelled_after_complete
        .verify_monotonic_progression(&base)
        .err()
        .ok_or("post-publish cancellation must fail")?;
    assert_eq!(cancel_err.recovery_class(), RecoveryClass::RebaseRequired);

    // Indeterminate receipt with reconciliationObligation CANNOT rewrite to Complete or drop ob!
    let mut ind = staged.clone();
    ind.state = TransferReceiptStateV1::Indeterminate;
    ind.semantic_state = Some(TransferSemanticStateV1::Indeterminate);
    ind.archive_state = Some(TransferArchiveStateV1::Indeterminate);
    ind.reconciliation_obligation = Some(TransferReconciliationObligationV1 {
        obligation_id: "ob:ind:41".to_owned(),
        fence: 41,
        reason: "commit_ack_timeout".to_owned(),
    });
    assert!(base.verify_monotonic_progression(&ind).is_err());

    let mut dropped_ob = ind.clone();
    dropped_ob.reconciliation_obligation = None;
    assert!(dropped_ob.verify_monotonic_progression(&ind).is_err());

    // Any silent mutation across replay fails verify_preserved_distinctions!
    let mut drifted = base.clone();
    drifted.bytes += 1;
    assert!(drifted.verify_preserved_distinctions(&base).is_err());

    Ok(())
}

#[test]
fn transfer_receipt_v1_rejects_hostile_json_missing_fields_and_nullability_violations() -> TestResult
{
    let base = full_archive_complete_receipt();
    let valid_json = base.to_canonical_json()?;

    for raw in ["", "[]", "null", "42", "{bad"] {
        assert!(TransferReceiptV1::from_json(raw).is_err());
    }
    let dup = valid_json.replacen(
        "\"state\":\"complete\"",
        "\"state\":\"complete\",\"state\":\"complete\"",
        1,
    );
    assert!(TransferReceiptV1::from_json(&dup).is_err());

    let bad_schema = valid_json.replace("fss.transfer_receipt.v1", "fss.transfer_receipt.v2");
    assert_eq!(
        TransferReceiptV1::from_json(&bad_schema),
        Err(TransferReceiptError::SchemaMismatch {
            expected: TransferReceiptV1::SCHEMA,
            observed: "fss.transfer_receipt.v2".to_owned(),
        })
    );

    // Unknown keys (`additionalProperties: false`) on root & all nested objects.
    for (needle, replacement) in [
        ("{", "{\"rogue\":1,"),
        ("\"pathStates\":[{", "\"pathStates\":[{\"rogue\":1,"),
        ("\"counters\":{", "\"counters\":{\"rogue\":1,"),
        ("\"repair\":{", "\"repair\":{\"rogue\":1,"),
        ("\"verification\":{", "\"verification\":{\"rogue\":1,"),
    ] {
        let tampered = valid_json.replacen(needle, replacement, 1);
        assert_ne!(tampered, valid_json);
        assert!(TransferReceiptV1::from_json(&tampered).is_err());
    }

    // Non-nullable optional fields MUST reject explicit `null`.
    for (needle, replacement) in [
        (
            "\"semanticState\":\"atp.semantic.receipt_sealed\"",
            "\"semanticState\":null",
        ),
        (
            "\"archiveState\":\"atp.archive.complete\"",
            "\"archiveState\":null",
        ),
        ("\"publicationFence\":42", "\"publicationFence\":null"),
        (
            "\"providerTuple\":\"s3://owner-archive/site01/gen-1\"",
            "\"providerTuple\":null",
        ),
    ] {
        let null_tampered = valid_json.replacen(needle, replacement, 1);
        assert_ne!(null_tampered, valid_json);
        assert!(
            TransferReceiptV1::from_json(&null_tampered).is_err(),
            "explicit null for non-nullable {needle} MUST fail"
        );
    }

    // Missing EACH of the 10 required root fields MUST be rejected.
    let required = [
        "schema",
        "transferId",
        "rootDigest",
        "state",
        "source",
        "destination",
        "bytes",
        "objects",
        "verification",
        "timestamps",
    ];
    let parsed_root = fss_core::json_input::parse(&valid_json)?;
    let root_obj = parsed_root.object().ok_or("root object")?;
    for req_key in required {
        let mut clone = root_obj.clone();
        assert!(clone.remove(req_key).is_some(), "missing {req_key}");
        assert!(
            TransferReceiptV1::from_json_value(&fss_core::json_input::Value::Object(clone))
                .is_err(),
            "omitting required field '{req_key}' MUST fail"
        );
    }

    // Duplicate pathIds, whitespace-only source, bidi chars MUST fail.
    let mut dup_path = base.clone();
    if let Some(ps) = &mut dup_path.path_states {
        ps[1].path_id = ps[0].path_id.clone();
    }
    assert!(dup_path.validate().is_err());

    let mut ws_src = base.clone();
    ws_src.source = "   ".to_owned();
    assert!(ws_src.validate().is_err());

    let mut bidi_dst = base;
    bidi_dst.destination = "vault\u{202E}spoof".to_owned();
    assert!(bidi_dst.validate().is_err());

    // Direct Value::Number with non-canonical leading '+' MUST fail.
    let mut plus_obj = root_obj.clone();
    plus_obj.insert(
        "bytes".to_owned(),
        fss_core::json_input::Value::Number("+8192".to_owned()),
    );
    assert!(
        TransferReceiptV1::from_json_value(&fss_core::json_input::Value::Object(plus_obj)).is_err()
    );

    Ok(())
}

#[test]
fn transfer_receipt_v1_seeded_property_roundtrip() -> TestResult {
    const SEED: u64 = 0x5CA1_E000_0030_0019;
    let mut rng = SeededRng::new(SEED);

    for idx in 0..24usize {
        let archive_mode = idx % 2 == 0;
        let fence = 10 + (idx as u64);
        let root_digest = rng.next_digest("root");
        let por = archive_mode.then(|| rng.next_digest("por"));
        let mut timestamps = BTreeMap::new();
        timestamps.insert("firstEventNs".to_owned(), (idx as i128) * 1000);
        timestamps.insert("lastEventNs".to_owned(), (idx as i128) * 1000 + 500);

        let receipt = TransferReceiptV1 {
            transfer_id: format!("xfer:seed:{idx:03}"),
            root_digest,
            state: if archive_mode {
                TransferReceiptStateV1::Complete
            } else {
                TransferReceiptStateV1::RootPublished
            },
            semantic_state: Some(TransferSemanticStateV1::RootCommitted),
            archive_state: archive_mode.then_some(TransferArchiveStateV1::Complete),
            path_states: Some(vec![TransferPathStateEntryV1 {
                path_id: format!("p-{idx}"),
                state: TransferPathStateV1::Closed,
                live_work: 0,
            }]),
            publication_fence: Some(fence),
            contract_basis_digest: Some(rng.next_digest("basis")),
            counters: Some(TransferCountersV1 {
                offered_bytes: 4096,
                received_bytes: 4096,
                verified_bytes: 4096,
                committed_bytes: 4096,
                reused_bytes: 0,
                offered_objects: 2,
                verified_objects: 2,
                committed_objects: 2,
            }),
            provider_tuple: archive_mode.then(|| format!("s3://vault/{idx}")),
            proof_of_retrievability: por,
            reconciliation_obligation: None,
            source: format!("edge-{idx}"),
            destination: format!("vault-{idx}"),
            bytes: 4096,
            objects: 2,
            paths: Some(vec![format!("p-{idx}")]),
            repair: Some(TransferRepairV1 {
                symbols_used: Some((idx % 3) as u64),
                post_repair_digest: (idx % 3 != 0).then_some(root_digest),
            }),
            verification: TransferVerificationV1 {
                manifest: true,
                objects: true,
                closure: true,
                root: true,
                retrievability: archive_mode.then_some(true),
            },
            timestamps,
            journal_digest: Some(rng.next_digest("journal")),
            error_id: None,
        };

        let wire = receipt.to_canonical_bytes()?;
        let json = receipt.to_canonical_json()?;
        let from_wire = TransferReceiptV1::from_canonical_bytes(&wire)?;
        let from_json = TransferReceiptV1::from_json(&json)?;
        assert_eq!(from_wire, receipt);
        assert_eq!(from_json, receipt);
        assert_eq!(from_json.to_canonical_bytes()?, wire);
        assert_eq!(from_json.receipt_digest()?, receipt.receipt_digest()?);
    }
    Ok(())
}

#[test]
fn transfer_receipt_v1_emitted_json_validates_against_draft_2020_12_schema_via_oracle() -> TestResult
{
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema = root.join("schemas/transfer_receipt.v1.json");

    let mut ind = full_archive_complete_receipt();
    ind.state = TransferReceiptStateV1::Indeterminate;
    ind.semantic_state = Some(TransferSemanticStateV1::Indeterminate);
    ind.archive_state = Some(TransferArchiveStateV1::Indeterminate);
    ind.proof_of_retrievability = None;
    ind.verification.root = false;
    ind.verification.retrievability = Some(false);
    ind.reconciliation_obligation = Some(TransferReconciliationObligationV1 {
        obligation_id: "ob:atp:indeterminate:42".to_owned(),
        fence: 42,
        reason: "commit_ack_timeout".to_owned(),
    });
    ind.error_id = Some("ERR-PUBLICATION-LOCAL-INDETERMINATE-001".to_owned());

    let mut post_scrub_quar = full_archive_complete_receipt();
    post_scrub_quar.state = TransferReceiptStateV1::Quarantined;
    post_scrub_quar.semantic_state = Some(TransferSemanticStateV1::ReceiptSealed);
    post_scrub_quar.archive_state = Some(TransferArchiveStateV1::Quarantined);
    post_scrub_quar.verification = TransferVerificationV1 {
        manifest: true,
        objects: false,
        closure: false,
        root: false,
        retrievability: Some(false),
    };
    post_scrub_quar.error_id = Some("ERR-ARCHIVE-VERIFY-001".to_owned());

    let cases = [
        (
            "archive_complete_full",
            full_archive_complete_receipt().to_canonical_json()?,
        ),
        (
            "minimal_required_only",
            minimal_required_only_receipt().to_canonical_json()?,
        ),
        ("indeterminate_with_obligation", ind.to_canonical_json()?),
        (
            "post_scrub_quarantined",
            post_scrub_quar.to_canonical_json()?,
        ),
    ];

    let tmp_dir = std::env::temp_dir().join(format!(
        "fss-transfer-receipt-oracle-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp_dir)?;
    for (name, json_text) in cases {
        let out_file = tmp_dir.join(format!("{name}.json"));
        std::fs::write(&out_file, &json_text)?;
        let output = Command::new("python3")
            .arg(&validator)
            .arg(&schema)
            .arg(&out_file)
            .output()?;
        let _ = std::fs::remove_file(&out_file);
        assert!(
            output.status.success(),
            "json_instance_validate.py failed for {name}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let _ = std::fs::remove_dir(&tmp_dir);
    Ok(())
}
