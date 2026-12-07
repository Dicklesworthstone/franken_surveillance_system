#![forbid(unsafe_code)]
//! Contract, fault, cancellation, encryption, durability, and RemoteProviderSimulator
//! verification suite for `FSS-068` (`fss-x4a.13.8`): incident retrieval and verification.

use std::collections::BTreeSet;

use fss_core::{CanonicalEncode, ContentDigest, Generation, TimestampNs};
use fss_object::encryption::{CipherSuite, EncryptionContextManifest};
use fss_object::incident_retrieval::simulator_engine::{
    CAP_INCIDENT_RETRIEVE, ERR_AUTHORITY, ERR_BASIS_DRIFT, ERR_BUDGET, ERR_CANCELLED, ERR_CORRUPT,
    ERR_CYCLE_OR_DEPTH, ERR_DURABILITY, ERR_ENCRYPTION, ERR_EXPIRED, ERR_INDETERMINATE,
    ERR_MISSING, ERR_PRIVACY, ERR_SECRET, ERR_STALE_GEN, ERR_TAMPER, ERR_WITNESS,
    EncryptionContextBinding, INCIDENT_RETRIEVAL_FORMAT_VERSION, InMemoryArchiveBackend,
    IncidentRetrievalAuthority, IncidentRetrievalReceipt, IncidentRetrievalRequest,
    IncidentRetrievalState, PrivacyRetrievalClass, RetrievalBudget, RetrievalCancelPoint,
    RetrievalRecoveryClass, SimulatorArchiveBackend, retrieve_and_verify_incident,
    simulator_object_key, verify_retrieval_receipt,
};
use fss_object::provider::PublicationState;
use fss_object::provider::remote_simulator::{
    FaultKind, FaultOperation, FaultRule, RemoteFaultSchedule, RemoteProviderSimulator,
    SimulatorLimits,
};
use fss_object::{InMemoryObjectStore, ObjectLimits, ObjectManifest};

type Test = Result<(), Box<dyn std::error::Error>>;

fn emit_caplog(step: &str, seed: u64, receipt: &IncidentRetrievalReceipt) {
    let repro = format!(
        "cargo test --locked --offline -p fss-object --test incident_retrieval_contract {step}"
    );
    println!("{}", receipt.to_jsonl_line(step, seed, &repro));
    let summary = format!(
        "{{\"seed\":{seed},\"state\":\"{}\",\"root_published\":{},\"verified\":{},\"receipt_digest\":\"{}\"}}",
        receipt.state.as_str(),
        receipt.root_published,
        receipt.verified_objects.len(),
        receipt.receipt_digest,
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"expected\":{summary},\"observed\":{summary}}}"
    );
}

struct IncidentFixture {
    backend: InMemoryArchiveBackend,
    root_manifest: ObjectManifest,
    nested_manifest: ObjectManifest,
    leaf_a: ContentDigest,
    leaf_b: ContentDigest,
    shared_leaf: ContentDigest,
    metadata: ContentDigest,
    enc_manifest: EncryptionContextManifest,
}

fn build_incident_fixture() -> Result<IncidentFixture, Box<dyn std::error::Error>> {
    let mut backend = InMemoryArchiveBackend::new();
    let leaf_a = backend.put_object(
        b"fss-incident-cam01-h264-segment-001",
        PublicationState::Replicated,
        2,
    );
    let leaf_b = backend.put_object(
        b"fss-incident-cam02-h264-segment-002",
        PublicationState::Replicated,
        2,
    );
    let shared_leaf = backend.put_object(
        b"fss-incident-shared-timing-sidecar",
        PublicationState::Protected,
        3,
    );
    let metadata = backend.put_object(
        b"fss-incident-metadata-capsule-v1",
        PublicationState::Durable,
        2,
    );

    // Nested sub-manifest references leaf_b and shared_leaf (DAG diamond with root!).
    let nested_manifest =
        ObjectManifest::new("fss.incident_camera_bundle.v1", [leaf_b, shared_leaf], None)?;
    backend.put_manifest(&nested_manifest, PublicationState::Replicated, 2);

    // Top-level root references leaf_a, shared_leaf (DAG dedup), nested_manifest, and metadata.
    let root_manifest = ObjectManifest::new(
        "fss.incident_closure.v1",
        [leaf_a, shared_leaf, nested_manifest.root()],
        Some(metadata),
    )?;
    backend.put_manifest(&root_manifest, PublicationState::Replicated, 2);

    let enc_manifest = EncryptionContextManifest::genesis(
        CipherSuite::Aes256Gcm,
        "kms-key:incident-archive-2026-q4",
        [0x42u8; 16],
        vec![leaf_a, leaf_b, shared_leaf, metadata],
    )?;

    Ok(IncidentFixture {
        backend,
        root_manifest,
        nested_manifest,
        leaf_a,
        leaf_b,
        shared_leaf,
        metadata,
        enc_manifest,
    })
}

fn base_request(fix: &IncidentFixture, with_encryption: bool) -> IncidentRetrievalRequest {
    let basis = ContentDigest::sha256(b"contract-basis:fss-068-v1");
    let mut nested = BTreeSet::new();
    nested.insert(fix.nested_manifest.root());
    IncidentRetrievalRequest {
        format_version: INCIDENT_RETRIEVAL_FORMAT_VERSION,
        incident_id: "INC-2026-11-22-001".to_owned(),
        request_id: "req:incident-001:attempt-1".to_owned(),
        root_digest: fix.root_manifest.root(),
        expected_manifest_kind: Some("fss.incident_closure.v1".to_owned()),
        declared_nested_manifests: nested,
        expected_contract_basis_digest: basis,
        min_publication_state: PublicationState::Durable,
        require_retrievability_witness: true,
        encryption_binding: with_encryption.then(|| EncryptionContextBinding {
            expected_manifest_digest: fix.enc_manifest.digest(),
            expected_suite: CipherSuite::Aes256Gcm,
            expected_key_id: "kms-key:incident-archive-2026-q4".to_owned(),
            expected_generation: Generation::GENESIS,
            manifest: fix.enc_manifest.clone(),
            expected_predecessor: None,
        }),
        budget: RetrievalBudget::default(),
    }
}

fn base_authority(req: &IncidentRetrievalRequest) -> IncidentRetrievalAuthority {
    IncidentRetrievalAuthority {
        principal: "principal:incident-investigator".to_owned(),
        capability: CAP_INCIDENT_RETRIEVE.to_owned(),
        capability_active: true,
        privacy_projection: PrivacyRetrievalClass::AuthorizedOperatorRedacted,
        contract_basis_digest: req.expected_contract_basis_digest,
        expected_authority_generation: 4,
        active_authority_generation: 4,
        lease_fence: 10,
        active_lease_fence: 10,
        now: TimestampNs(1_760_000_000_000_000_000),
        expires_at: TimestampNs(1_760_003_600_000_000_000),
        cancel_at: None,
    }
}

#[test]
fn fss068_nominal_nested_dag_encryption_witness_and_deterministic_replay() -> Test {
    let mut fix1 = build_incident_fixture()?;
    let req = base_request(&fix1, true);
    let auth = base_authority(&req);
    let mut store1 = InMemoryObjectStore::new(ObjectLimits::default());

    let rep1 = retrieve_and_verify_incident(&req, &auth, &mut fix1.backend, &mut store1);
    assert_eq!(rep1.state, IncidentRetrievalState::Verified, "{rep1:?}");
    assert!(rep1.root_published);
    assert!(rep1.closure_digest.is_some());
    assert_eq!(rep1.verified_objects.len(), 6); // root + nested + leaf_a + leaf_b + shared_leaf + metadata
    assert_eq!(rep1.witnesses.len(), 6);
    assert_eq!(rep1.cost.objects_reused_dedup, 1); // shared_leaf deduplicated across diamond DAG
    assert!(!rep1.grants_effect_authority);
    assert!(!rep1.can_mutate_canonical_ledger);
    assert!(!rep1.certifies_physical_absence);
    verify_retrieval_receipt(&rep1, &store1)?;

    // Second independent run produces bit-identical closure and receipt digests.
    let mut fix2 = build_incident_fixture()?;
    let mut store2 = InMemoryObjectStore::new(ObjectLimits::default());
    let rep2 = retrieve_and_verify_incident(&req, &auth, &mut fix2.backend, &mut store2);
    assert_eq!(rep1.closure_digest, rep2.closure_digest);
    assert_eq!(rep1.receipt_digest, rep2.receipt_digest);
    verify_retrieval_receipt(&rep2, &store2)?;

    emit_caplog(
        "fss068_nominal_nested_dag_encryption_witness_and_deterministic_replay",
        2026112201,
        &rep1,
    );
    Ok(())
}

#[test]
fn fss068_authority_privacy_expiry_basis_generation_fence_and_secret_refusals() -> Test {
    let mut fix = build_incident_fixture()?;
    let req = base_request(&fix, false);
    let base_auth = base_authority(&req);
    let mut store = InMemoryObjectStore::new(ObjectLimits::default());

    // 1. Revoked capability.
    let mut a_rev = base_auth.clone();
    a_rev.capability_active = false;
    let r_rev = retrieve_and_verify_incident(&req, &a_rev, &mut fix.backend, &mut store);
    assert_eq!(r_rev.state, IncidentRetrievalState::Refused);
    assert_eq!(r_rev.error_code.as_deref(), Some(ERR_AUTHORITY));
    assert_eq!(r_rev.cost.backend_ops, 0);
    verify_retrieval_receipt(&r_rev, &store)?;

    // 2. Privacy denied.
    let mut a_priv = base_auth.clone();
    a_priv.privacy_projection = PrivacyRetrievalClass::Denied;
    let r_priv = retrieve_and_verify_incident(&req, &a_priv, &mut fix.backend, &mut store);
    assert_eq!(r_priv.state, IncidentRetrievalState::Refused);
    assert_eq!(r_priv.error_code.as_deref(), Some(ERR_PRIVACY));
    assert_eq!(r_priv.cost.backend_ops, 0);

    // 3. Expired authority.
    let mut a_exp = base_auth.clone();
    a_exp.now = a_exp.expires_at;
    let r_exp = retrieve_and_verify_incident(&req, &a_exp, &mut fix.backend, &mut store);
    assert_eq!(r_exp.state, IncidentRetrievalState::Refused);
    assert_eq!(r_exp.error_code.as_deref(), Some(ERR_EXPIRED));

    // 4. ContractBasis drift.
    let mut a_basis = base_auth.clone();
    a_basis.contract_basis_digest = ContentDigest::sha256(b"drifted-basis");
    let r_basis = retrieve_and_verify_incident(&req, &a_basis, &mut fix.backend, &mut store);
    assert_eq!(r_basis.state, IncidentRetrievalState::Refused);
    assert_eq!(r_basis.error_code.as_deref(), Some(ERR_BASIS_DRIFT));

    // 5. Stale authority generation and stale lease fence.
    let mut a_gen = base_auth.clone();
    a_gen.active_authority_generation = 9;
    let r_gen = retrieve_and_verify_incident(&req, &a_gen, &mut fix.backend, &mut store);
    assert_eq!(r_gen.state, IncidentRetrievalState::Refused);
    assert_eq!(r_gen.error_code.as_deref(), Some(ERR_STALE_GEN));

    let mut a_fence = base_auth.clone();
    a_fence.active_lease_fence = 15;
    let r_fence = retrieve_and_verify_incident(&req, &a_fence, &mut fix.backend, &mut store);
    assert_eq!(r_fence.state, IncidentRetrievalState::Refused);
    assert_eq!(r_fence.error_code.as_deref(), Some(ERR_STALE_GEN));

    // 6. Secret/credential in request fails closed before backend I/O.
    let mut req_secret = req.clone();
    req_secret.incident_id = "rtsp://admin:hunter2@10.0.0.5/live".to_owned();
    let r_secret =
        retrieve_and_verify_incident(&req_secret, &base_auth, &mut fix.backend, &mut store);
    assert_eq!(r_secret.state, IncidentRetrievalState::Refused);
    assert_eq!(r_secret.error_code.as_deref(), Some(ERR_SECRET));
    assert_eq!(r_secret.cost.backend_ops, 0);
    assert_eq!(store.object_count(), 0);
    assert!(
        !r_secret
            .to_jsonl_line("secret_check", 0, "repro")
            .contains("hunter2"),
        "ERR_SECRET receipt must never echo rejected credentials"
    );
    verify_retrieval_receipt(&r_secret, &store)?;

    emit_caplog(
        "fss068_authority_privacy_expiry_basis_generation_fence_and_secret_refusals",
        2026112202,
        &r_rev,
    );
    Ok(())
}

#[test]
fn fss068_corrupt_readback_missing_retired_and_durability_floor_preserve_root_last() -> Test {
    // 1. Corrupt child readback -> QuarantinedCorrupt, root NOT published.
    let mut fix_c = build_incident_fixture()?;
    fix_c.backend.inject_corrupt_readback(fix_c.leaf_b);
    let req = base_request(&fix_c, false);
    let auth = base_authority(&req);
    let mut store_c = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_c = retrieve_and_verify_incident(&req, &auth, &mut fix_c.backend, &mut store_c);
    assert_eq!(rep_c.state, IncidentRetrievalState::QuarantinedCorrupt);
    assert_eq!(rep_c.error_code.as_deref(), Some(ERR_CORRUPT));
    assert_eq!(rep_c.corrupt_objects, vec![fix_c.leaf_b]);
    assert!(!rep_c.root_published);
    assert_eq!(store_c.published_manifest_count(), 0);
    verify_retrieval_receipt(&rep_c, &store_c)?;

    // 2. Missing leaf -> PartialPreserved with valid siblings retained, root NOT published.
    let mut fix_m = build_incident_fixture()?;
    fix_m.backend.inject_missing(fix_m.leaf_b);
    let mut store_m = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_m = retrieve_and_verify_incident(&req, &auth, &mut fix_m.backend, &mut store_m);
    assert_eq!(rep_m.state, IncidentRetrievalState::PartialPreserved);
    assert_eq!(rep_m.error_code.as_deref(), Some(ERR_MISSING));
    assert_eq!(rep_m.missing_objects, vec![fix_m.leaf_b]);
    assert!(!rep_m.root_published);
    assert_eq!(store_m.published_manifest_count(), 0);
    verify_retrieval_receipt(&rep_m, &store_m)?;

    // 3. Retired child object -> PartialPreserved, root NOT published.
    let mut fix_r = build_incident_fixture()?;
    fix_r
        .backend
        .set_state(fix_r.metadata, PublicationState::Retired);
    let mut store_r = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_r = retrieve_and_verify_incident(&req, &auth, &mut fix_r.backend, &mut store_r);
    assert_eq!(rep_r.state, IncidentRetrievalState::PartialPreserved);
    assert_eq!(rep_r.error_code.as_deref(), Some(ERR_MISSING));
    assert!(!rep_r.root_published);
    verify_retrieval_receipt(&rep_r, &store_r)?;

    // 4. Durability floor breach (object only Staged/Visible when Durable required).
    let mut fix_d = build_incident_fixture()?;
    fix_d
        .backend
        .set_state(fix_d.leaf_a, PublicationState::Visible);
    let mut store_d = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_d = retrieve_and_verify_incident(&req, &auth, &mut fix_d.backend, &mut store_d);
    assert_eq!(rep_d.state, IncidentRetrievalState::PartialPreserved);
    assert_eq!(rep_d.error_code.as_deref(), Some(ERR_DURABILITY));
    assert!(!rep_d.root_published);
    verify_retrieval_receipt(&rep_d, &store_d)?;

    emit_caplog(
        "fss068_corrupt_readback_missing_retired_and_durability_floor_preserve_root_last",
        2026112203,
        &rep_c,
    );
    Ok(())
}

#[test]
fn fss068_cooperative_cancellation_at_every_checkpoint_leaves_zero_published_root() -> Test {
    let points = [
        RetrievalCancelPoint::BeforeFetch,
        RetrievalCancelPoint::AfterRootManifestFetch,
        RetrievalCancelPoint::AfterChildFetch(0),
        RetrievalCancelPoint::AfterChildFetch(2),
        RetrievalCancelPoint::BeforeWitnessVerification,
        RetrievalCancelPoint::BeforeRootPublish,
    ];
    let mut last_receipt = None;
    for cp in points {
        let mut fix = build_incident_fixture()?;
        let req = base_request(&fix, true);
        let mut auth = base_authority(&req);
        auth.cancel_at = Some(cp);
        let mut store = InMemoryObjectStore::new(ObjectLimits::default());
        let rep = retrieve_and_verify_incident(&req, &auth, &mut fix.backend, &mut store);
        assert_eq!(rep.state, IncidentRetrievalState::Cancelled, "cp={cp:?}");
        assert_eq!(rep.error_code.as_deref(), Some(ERR_CANCELLED));
        assert!(!rep.root_published);
        assert!(rep.safe_retry);
        assert_eq!(rep.recovery_class, RetrievalRecoveryClass::SafeRetry);
        assert_eq!(store.published_manifest_count(), 0);
        verify_retrieval_receipt(&rep, &store)?;
        last_receipt = Some(rep);
    }
    emit_caplog(
        "fss068_cooperative_cancellation_at_every_checkpoint_leaves_zero_published_root",
        2026112204,
        last_receipt.as_ref().expect("last receipt present"),
    );
    Ok(())
}

#[test]
fn fss068_encryption_rotation_coverage_and_tamper_detection() -> Test {
    let mut fix = build_incident_fixture()?;
    // 1. Valid encryption rotation (generation 2 naming genesis predecessor) passes.
    let rotated = fix.enc_manifest.rotate(
        CipherSuite::ChaCha20Poly1305,
        "kms-key:incident-archive-2026-q4-v2",
        [0x99u8; 16],
        vec![fix.leaf_a, fix.leaf_b, fix.shared_leaf, fix.metadata],
        Generation::from_u64(2),
    )?;
    let mut req_rot = base_request(&fix, false);
    req_rot.encryption_binding = Some(EncryptionContextBinding {
        expected_manifest_digest: rotated.digest(),
        expected_suite: CipherSuite::ChaCha20Poly1305,
        expected_key_id: "kms-key:incident-archive-2026-q4-v2".to_owned(),
        expected_generation: Generation::from_u64(2),
        manifest: rotated,
        expected_predecessor: Some(fix.enc_manifest.clone()),
    });
    let auth = base_authority(&req_rot);
    let mut store = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_rot = retrieve_and_verify_incident(&req_rot, &auth, &mut fix.backend, &mut store);
    assert_eq!(
        rep_rot.state,
        IncidentRetrievalState::Verified,
        "{rep_rot:?}"
    );
    assert_eq!(rep_rot.encryption_generation, Some(2));
    verify_retrieval_receipt(&rep_rot, &store)?;

    // 2. Uncovered leaf in encryption manifest refuses root publication.
    let partial_enc = EncryptionContextManifest::genesis(
        CipherSuite::Aes256Gcm,
        "kms-key:incomplete",
        [0x11u8; 16],
        vec![fix.leaf_a, fix.shared_leaf, fix.metadata], // omits leaf_b!
    )?;
    let mut req_uncov = base_request(&fix, false);
    req_uncov.encryption_binding = Some(EncryptionContextBinding {
        expected_manifest_digest: partial_enc.digest(),
        expected_suite: CipherSuite::Aes256Gcm,
        expected_key_id: "kms-key:incomplete".to_owned(),
        expected_generation: Generation::GENESIS,
        manifest: partial_enc,
        expected_predecessor: None,
    });
    let mut store2 = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_uncov = retrieve_and_verify_incident(&req_uncov, &auth, &mut fix.backend, &mut store2);
    assert_eq!(rep_uncov.state, IncidentRetrievalState::PartialPreserved);
    assert_eq!(rep_uncov.error_code.as_deref(), Some(ERR_ENCRYPTION));
    assert!(!rep_uncov.root_published);
    verify_retrieval_receipt(&rep_uncov, &store2)?;

    // 3. Standalone verifier catches BOTH receipt tampering AND post-retrieval store corruption.
    let mut tampered_receipt = rep_rot.clone();
    tampered_receipt.detail.push_str(" tampered");
    assert_eq!(
        verify_retrieval_receipt(&tampered_receipt, &store)
            .expect_err("tampered receipt must fail")
            .code,
        ERR_TAMPER
    );
    store.corrupt_for_test(fix.leaf_a)?;
    assert_eq!(
        verify_retrieval_receipt(&rep_rot, &store)
            .expect_err("corrupted target store must fail standalone check")
            .code,
        ERR_TAMPER
    );

    emit_caplog(
        "fss068_encryption_rotation_coverage_and_tamper_detection",
        2026112205,
        &rep_rot,
    );
    Ok(())
}

#[test]
fn fss068_bounded_retries_budget_depth_and_witness_failure_matrix() -> Test {
    // 1. Transient + rate-limit faults within max_retries_per_object recover cleanly.
    let mut fix1 = build_incident_fixture()?;
    fix1.backend.inject_transient_failures(fix1.leaf_a, 2);
    fix1.backend.inject_rate_limits(fix1.leaf_b, 1);
    let req = base_request(&fix1, false);
    let auth = base_authority(&req);
    let mut store1 = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_ok = retrieve_and_verify_incident(&req, &auth, &mut fix1.backend, &mut store1);
    assert_eq!(rep_ok.state, IncidentRetrievalState::Verified, "{rep_ok:?}");
    assert_eq!(rep_ok.cost.retries_performed, 3);
    verify_retrieval_receipt(&rep_ok, &store1)?;

    // 2. Transient faults exceeding retry ceiling terminate Indeterminate, root unpublished.
    let mut fix2 = build_incident_fixture()?;
    fix2.backend.inject_transient_failures(fix2.leaf_a, 5);
    let mut store2 = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_indet = retrieve_and_verify_incident(&req, &auth, &mut fix2.backend, &mut store2);
    assert_eq!(rep_indet.state, IncidentRetrievalState::Indeterminate);
    assert_eq!(rep_indet.error_code.as_deref(), Some(ERR_INDETERMINATE));
    assert!(!rep_indet.root_published);
    verify_retrieval_receipt(&rep_indet, &store2)?;

    // 3. Object budget exhaustion -> PartialPreserved, root unpublished.
    let mut fix3 = build_incident_fixture()?;
    let mut req_budget = req.clone();
    req_budget.budget.max_objects = 3;
    let mut store3 = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_budget =
        retrieve_and_verify_incident(&req_budget, &auth, &mut fix3.backend, &mut store3);
    assert_eq!(rep_budget.state, IncidentRetrievalState::PartialPreserved);
    assert_eq!(rep_budget.error_code.as_deref(), Some(ERR_BUDGET));
    assert!(!rep_budget.root_published);
    verify_retrieval_receipt(&rep_budget, &store3)?;

    // 4. Depth ceiling exceeded (nested manifest at depth 1 -> grandchildren at depth 2 > max_depth 1).
    let mut fix4 = build_incident_fixture()?;
    let mut req_depth = req.clone();
    req_depth.budget.max_depth = 1;
    let mut store4 = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_depth = retrieve_and_verify_incident(&req_depth, &auth, &mut fix4.backend, &mut store4);
    assert_eq!(rep_depth.state, IncidentRetrievalState::QuarantinedCorrupt);
    assert_eq!(rep_depth.error_code.as_deref(), Some(ERR_CYCLE_OR_DEPTH));
    assert!(!rep_depth.root_published);
    verify_retrieval_receipt(&rep_depth, &store4)?;

    // 5. Retrievability witness failure refuses publication -> Indeterminate.
    let mut fix5 = build_incident_fixture()?;
    fix5.backend
        .inject_witness_failure(fix5.shared_leaf, "replica checksum parity unreadable");
    let mut store5 = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_wit = retrieve_and_verify_incident(&req, &auth, &mut fix5.backend, &mut store5);
    assert_eq!(rep_wit.state, IncidentRetrievalState::Indeterminate);
    assert_eq!(rep_wit.error_code.as_deref(), Some(ERR_WITNESS));
    assert!(!rep_wit.root_published);
    verify_retrieval_receipt(&rep_wit, &store5)?;

    emit_caplog(
        "fss068_bounded_retries_budget_depth_and_witness_failure_matrix",
        2026112206,
        &rep_ok,
    );
    Ok(())
}

#[test]
fn fss068_remote_provider_simulator_eventual_lag_convergence_and_corrupt_readback() -> Test {
    let leaf1_bytes = b"sim-incident-video-chunk-alpha";
    let leaf2_bytes = b"sim-incident-video-chunk-beta";
    let leaf1 = ContentDigest::sha256(leaf1_bytes);
    let leaf2 = ContentDigest::sha256(leaf2_bytes);
    let root_manifest = ObjectManifest::new("fss.incident_sim_closure.v1", [leaf1, leaf2], None)?;
    let root_bytes = root_manifest.canonical_bytes();

    // Part A: Simulator with default_visibility_lag = 2 -> initial retrieval is Indeterminate
    // (eventual lag), then after advancing 2 epochs it converges cleanly to Verified!
    let mut lag_schedule = RemoteFaultSchedule::clean(2026112207);
    lag_schedule.default_visibility_lag = 2;
    let mut sim_lag = RemoteProviderSimulator::new(SimulatorLimits::default(), lag_schedule)?;
    SimulatorArchiveBackend::seed_object(&mut sim_lag, leaf1_bytes, PublicationState::Replicated)?;
    SimulatorArchiveBackend::seed_object(&mut sim_lag, leaf2_bytes, PublicationState::Replicated)?;
    SimulatorArchiveBackend::seed_object(&mut sim_lag, &root_bytes, PublicationState::Replicated)?;

    let basis = ContentDigest::sha256(b"contract-basis:fss-068-sim");
    let req = IncidentRetrievalRequest {
        format_version: INCIDENT_RETRIEVAL_FORMAT_VERSION,
        incident_id: "INC-SIM-LAG-001".to_owned(),
        request_id: "req:sim-lag-1".to_owned(),
        root_digest: root_manifest.root(),
        expected_manifest_kind: Some("fss.incident_sim_closure.v1".to_owned()),
        declared_nested_manifests: BTreeSet::new(),
        expected_contract_basis_digest: basis,
        min_publication_state: PublicationState::Durable,
        require_retrievability_witness: true,
        encryption_binding: None,
        budget: RetrievalBudget::default(),
    };
    let auth = base_authority(&req);

    // Epoch 0: lagging -> Indeterminate, root NOT published.
    let mut store_lag = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_lag = {
        let mut backend = SimulatorArchiveBackend::new(&mut sim_lag);
        retrieve_and_verify_incident(&req, &auth, &mut backend, &mut store_lag)
    };
    assert_eq!(
        rep_lag.state,
        IncidentRetrievalState::Indeterminate,
        "{rep_lag:?}"
    );
    assert_eq!(rep_lag.error_code.as_deref(), Some(ERR_INDETERMINATE));
    assert_eq!(
        rep_lag.recovery_class,
        RetrievalRecoveryClass::ReconcileEventualLag
    );
    assert!(!rep_lag.root_published);
    verify_retrieval_receipt(&rep_lag, &store_lag)?;

    // Advance 2 logical epochs -> objects become visible -> Verified!
    sim_lag.advance_epoch(2);
    let mut store_conv = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_conv = {
        let mut backend = SimulatorArchiveBackend::new(&mut sim_lag);
        retrieve_and_verify_incident(&req, &auth, &mut backend, &mut store_conv)
    };
    assert_eq!(
        rep_conv.state,
        IncidentRetrievalState::Verified,
        "{rep_conv:?}"
    );
    assert!(rep_conv.root_published);
    assert_eq!(rep_conv.verified_objects.len(), 3);
    assert_eq!(rep_conv.witnesses.len(), 3);
    verify_retrieval_receipt(&rep_conv, &store_conv)?;

    // Duplicate verified_objects forgery (hiding missing closure member behind duplicate root) fails closed.
    let mut dup_receipt = rep_conv.clone();
    let root_rec = dup_receipt
        .verified_objects
        .iter()
        .find(|r| r.digest == dup_receipt.root_digest)
        .cloned()
        .ok_or("root record present")?;
    dup_receipt.verified_objects = vec![root_rec; 3];
    dup_receipt.closure_digest = Some(fss_object::incident_retrieval::compute_closure_digest(
        dup_receipt.root_digest,
        &dup_receipt.verified_objects,
        &dup_receipt.witnesses,
        dup_receipt.encryption_manifest_digest,
    ));
    dup_receipt.receipt_digest = dup_receipt.compute_digest();
    assert_eq!(
        verify_retrieval_receipt(&dup_receipt, &store_conv)
            .expect_err("duplicate verified_objects must fail closed")
            .code,
        fss_object::incident_retrieval::ERR_TAMPER
    );

    // Rogue unrelated object substitution forgery (same count, valid bytes in target store,
    // resealed closure + receipt digests, but wrong closure member) fails closed!
    let rogue_bytes = b"unrelated-rogue-object-outside-incident-closure";
    let rogue_digest = store_conv.put_verified(rogue_bytes)?;
    let mut subst_receipt = rep_conv.clone();
    for rec in &mut subst_receipt.verified_objects {
        if rec.digest == leaf2 {
            rec.digest = rogue_digest;
            rec.byte_len = rogue_bytes.len() as u64;
        }
    }
    subst_receipt.closure_digest = Some(fss_object::incident_retrieval::compute_closure_digest(
        subst_receipt.root_digest,
        &subst_receipt.verified_objects,
        &subst_receipt.witnesses,
        subst_receipt.encryption_manifest_digest,
    ));
    subst_receipt.receipt_digest = subst_receipt.compute_digest();
    assert_eq!(
        verify_retrieval_receipt(&subst_receipt, &store_conv)
            .expect_err("rogue closure substitution must fail closed")
            .code,
        fss_object::incident_retrieval::ERR_TAMPER
    );

    // Witness claiming zero readable_copies in Verified receipt fails closed even if resealed!
    let mut zero_copy_receipt = rep_conv.clone();
    zero_copy_receipt.witnesses[0].readable_copies = 0;
    zero_copy_receipt.closure_digest =
        Some(fss_object::incident_retrieval::compute_closure_digest(
            zero_copy_receipt.root_digest,
            &zero_copy_receipt.verified_objects,
            &zero_copy_receipt.witnesses,
            zero_copy_receipt.encryption_manifest_digest,
        ));
    zero_copy_receipt.receipt_digest = zero_copy_receipt.compute_digest();
    assert_eq!(
        verify_retrieval_receipt(&zero_copy_receipt, &store_conv)
            .expect_err("zero-copy witness in Verified receipt must fail closed")
            .code,
        fss_object::incident_retrieval::ERR_TAMPER
    );

    // Witness claiming Retired publication state in Verified receipt fails closed even if resealed!
    let mut retired_wit_receipt = rep_conv.clone();
    retired_wit_receipt.witnesses[0].state = PublicationState::Retired;
    retired_wit_receipt.closure_digest =
        Some(fss_object::incident_retrieval::compute_closure_digest(
            retired_wit_receipt.root_digest,
            &retired_wit_receipt.verified_objects,
            &retired_wit_receipt.witnesses,
            retired_wit_receipt.encryption_manifest_digest,
        ));
    retired_wit_receipt.receipt_digest = retired_wit_receipt.compute_digest();
    assert_eq!(
        verify_retrieval_receipt(&retired_wit_receipt, &store_conv)
            .expect_err("retired witness in Verified receipt must fail closed")
            .code,
        fss_object::incident_retrieval::ERR_TAMPER
    );

    // Part B: Simulator injects CorruptReadback on leaf2 -> QuarantinedCorrupt!
    let mut corrupt_schedule = RemoteFaultSchedule::clean(2026112208);
    corrupt_schedule.rules.push(
        FaultRule::always(FaultOperation::GetObject, FaultKind::CorruptReadback).for_digest(leaf2),
    );
    let mut sim_corrupt =
        RemoteProviderSimulator::new(SimulatorLimits::default(), corrupt_schedule)?;
    SimulatorArchiveBackend::seed_object(
        &mut sim_corrupt,
        leaf1_bytes,
        PublicationState::Replicated,
    )?;
    SimulatorArchiveBackend::seed_object(
        &mut sim_corrupt,
        leaf2_bytes,
        PublicationState::Replicated,
    )?;
    SimulatorArchiveBackend::seed_object(
        &mut sim_corrupt,
        &root_bytes,
        PublicationState::Replicated,
    )?;
    assert!(!simulator_object_key(leaf2).is_empty());

    let mut store_corrupt = InMemoryObjectStore::new(ObjectLimits::default());
    let rep_corrupt = {
        let mut backend = SimulatorArchiveBackend::new(&mut sim_corrupt);
        retrieve_and_verify_incident(&req, &auth, &mut backend, &mut store_corrupt)
    };
    assert_eq!(
        rep_corrupt.state,
        IncidentRetrievalState::QuarantinedCorrupt,
        "{rep_corrupt:?}"
    );
    assert_eq!(rep_corrupt.error_code.as_deref(), Some(ERR_CORRUPT));
    assert!(!rep_corrupt.root_published);
    verify_retrieval_receipt(&rep_corrupt, &store_corrupt)?;

    emit_caplog(
        "fss068_remote_provider_simulator_eventual_lag_convergence_and_corrupt_readback",
        2026112207,
        &rep_conv,
    );
    Ok(())
}
