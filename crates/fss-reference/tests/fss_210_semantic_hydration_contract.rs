#![forbid(unsafe_code)]
//! FSS-210 (`fss-x4a.24.10`) end-to-end contract suite: semantic handles and H0–H4 bounded
//! progressive hydration across `fss-core`, `fss-object`, and `fss-reference`.
//!
//! Proves:
//! 1. Full `H0 -> H1 -> H2 -> H3 (live PublishedSourceReader) -> H4 (quarantined laboratory
//!    expansion)` progressive single-use cursor ladder, plus replay/cross-session/expiry/tamper
//!    continuation refusals.
//! 2. `INV-086` non-rebinding and monotonic availability lifecycle (`Available -> Deleted/Expired`,
//!    stale-anchor refusal on superseded descriptors, resurrection and late-retention refusal).
//! 3. Capability, privacy, budget downgrade (`explicit-downgrade` invalidator, `Completeness::Partial`),
//!    and `H4` laboratory quarantine invariants (`!is_production_safe()`, `!may_claim_authority()`,
//!    `!may_authorize_effects()`).
//! 4. Live root-scoped `H3` source custody: cache-bypass refusal, `SourceMismatch` leaving cursor
//!    unconsumed for clean retry, `NotReachable` refusal, and zero source-payload caching.
//! 5. Real on-disk `ReferenceDeployment` `H0`/`H1`/`H2` (`build_event_hydration_catalog` +
//!    `build_event_h2_graph_neighborhood`) epistemic preservation, redaction, and secret-absence proof.
//! 6. Bit-identical deterministic replay across independent runs.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use fss_core::{
    AgentView, AlternateSystem, BudgetVector, CanonicalEncode, CaptureInterval, Completeness,
    ContentDigest, ContextAuthority, ContractBasis, ContractBasisRegistryBytes, ContractError,
    DecisionArtifactKind, DecisionPath, EventEvidence, EventHypothesis, EventId, EventKind,
    EventState, EvidenceClass, EvidenceEdgeRelation, H2PrivacyClass, H4LaboratoryExpansion,
    H4LaboratoryExpansionParams, HandleAvailability, HydrationArtifact, HydrationError,
    HydrationLevel, HydrationPurpose, HydrationRequest, HydrationRequestSpec, IntermediateArtifact,
    LaboratoryAccess, LaboratoryQuarantine, LedgerAnchor, OperationId, OracleComparison,
    PrincipalId, ProbabilityInterval, RedactionTransform, ReplayBundleRef, RootAuthoritySpec,
    SemanticHandle, SemanticHandleSpec, SessionId, TimestampNs,
};
use fss_object::{InMemoryObjectStore, ObjectLimits, ObjectManifest};
use fss_reference::agent_event_hydration::{
    EVENT_HYDRATION_CAPABILITY, EVENT_HYDRATION_QUERY_CAPABILITY, MAX_EVENT_HYDRATION_READ_BYTES,
    MAX_EVENT_HYDRATION_READ_OBJECTS, build_event_h2_graph_neighborhood,
    build_event_hydration_catalog, event_hydration_cost,
};
use fss_reference::agent_orient::{OrientLimits, OrientRequest, orient_deployment};
use fss_reference::retained_source::{ImmutableRetainedReadLimits, ImmutableRetainedSource};
use fss_reference::{
    PublishedSourceReader, ReferenceDeployment, ReferenceHydrationCatalog, ReferencePolicyAction,
    ReferencePolicyDecision, ReplayCx, SOURCE_OBJECT_CONTENT_TYPE, SourceHydrationError,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SOURCE_BYTES: &[u8] = b"PRIVATE_RAW_MEDIA_SENTINEL_MUST_NOT_LEAK_INTO_H0_H1_H2";

fn emit_caplog(
    step: &str,
    requirement_ids: &[&str],
    cases: u64,
    digest: ContentDigest,
    duration_ms: u128,
) {
    let reqs = requirement_ids
        .iter()
        .map(|id| format!("\"{id}\""))
        .collect::<Vec<_>>()
        .join(",");
    let payload = format!(
        "{{\"requirement_ids\":[{reqs}],\"cases\":{cases},\"hydration_digest\":\"{digest}\",\"ladder\":\"H0..H4\"}}"
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

fn level_cost(level: HydrationLevel) -> Result<BudgetVector, ContractError> {
    let (tokens, bytes) = match level {
        HydrationLevel::H0 => (64, 512),
        HydrationLevel::H1 => (256, 2_048),
        HydrationLevel::H2 => (1_024, 8_192),
        HydrationLevel::H3 => (4_096, 32_768),
        HydrationLevel::H4 => (8_192, 65_536),
    };
    BudgetVector::builder()
        .tokens(tokens)
        .bytes(bytes)
        .build()
        .map_err(ContractError::from)
}

fn build_h4_expansion(handle: &SemanticHandle) -> Result<H4LaboratoryExpansion, HydrationError> {
    let mut proof_roots = BTreeSet::new();
    proof_roots.insert(handle.subject_digest);
    proof_roots.insert(ContentDigest::sha256(b"fss-210:h4-independent-anchor"));
    H4LaboratoryExpansion::new(H4LaboratoryExpansionParams {
        handle_id: handle.handle_id.clone(),
        subject_id: handle.subject_id.clone(),
        subject_digest: handle.subject_digest,
        replay_bundle: ReplayBundleRef {
            bundle_id: "replay:fss-210:h4".to_owned(),
            bundle_digest: ContentDigest::sha256(b"fss-210:replay-bundle"),
            manifest_root: ContentDigest::sha256(b"fss-210:manifest-root"),
            seed: 2026_0831,
            delta_batch_count: 3,
            environment_digest: ContentDigest::sha256(b"fss-210:env-digest"),
        },
        intermediates: vec![IntermediateArtifact {
            stage_name: "stage:detector-logits".to_owned(),
            content_type: "application/octet-stream".to_owned(),
            digest: ContentDigest::sha256(b"fss-210:intermediate-0"),
            shape: vec![1, 8, 8],
            byte_count: 64,
        }],
        alternate_systems: vec![AlternateSystem {
            system_id: "oracle:reference-h264".to_owned(),
            version: "1.0.0".to_owned(),
            framework: "lab-oracle".to_owned(),
            quarantine_digest: ContentDigest::sha256(b"fss-210:quarantine-alt"),
        }],
        oracle_comparisons: vec![OracleComparison {
            comparison_id: "cmp:psnr-0".to_owned(),
            oracle_id: "oracle:reference-h264".to_owned(),
            metric_name: "psnr".to_owned(),
            discrepancy_score: 0.0,
            tolerance_threshold: 0.01,
            within_tolerance: true,
            oracle_version: "1.0.0".to_owned(),
        }],
        quarantine: LaboratoryQuarantine {
            quarantined_from_production: true,
            quarantine_receipt_digest: ContentDigest::sha256(b"fss-210:quarantine-receipt"),
            isolation_boundary: "sealed_lab_container".to_owned(),
            process_drain_witness: ContentDigest::sha256(b"fss-210:drain-witness"),
        },
        laboratory_access: handle.laboratory_access,
        purpose: HydrationPurpose::Qualification,
        anchor: handle.anchor.clone(),
        contract_basis: handle.contract_basis.clone(),
        estimated_cost: handle
            .estimated_cost(HydrationLevel::H4)
            .ok_or(HydrationError::LevelUnavailable)?,
        published_at: handle.published_at,
        retention_until: handle.retention_until,
        proof_roots,
        completeness: Completeness::Complete,
        applied_transform: handle.applied_transform.clone(),
    })
}

struct FullLadderFixture {
    catalog: ReferenceHydrationCatalog,
    store: InMemoryObjectStore,
    handle: SemanticHandle,
    source_root: ContentDigest,
    h4_expansion: H4LaboratoryExpansion,
}

fn full_ladder_fixture() -> TestResult<FullLadderFixture> {
    let mut store = InMemoryObjectStore::new(ObjectLimits::new(32, 65_536));
    let subject = store.put_verified(SOURCE_BYTES)?;
    let metadata = store.put_verified(b"fss-210 source custody metadata")?;
    let source_root = store
        .publish_manifest(ObjectManifest::new("source", [subject], Some(metadata))?)?
        .root;

    let levels = BTreeSet::from(HydrationLevel::ALL);
    let mut anchor = LedgerAnchor::genesis("site:fss-210");
    anchor.commit_sequence = 5;

    let mut costs = BTreeMap::new();
    for level in &levels {
        costs.insert(*level, level_cost(*level)?);
    }

    let handle = SemanticHandle::publish(SemanticHandleSpec {
        contract_basis: ContractBasis::from_registry_bytes(ContractBasisRegistryBytes::new(
            b"schemas",
            b"operations",
            b"views",
            b"capabilities",
            b"errors",
            b"costs",
            "fss-210:ladder:v1",
        )),
        anchor,
        subject_id: "evidence:fss-210:clip-0".to_owned(),
        subject_digest: subject,
        semantic_type: "evidence_bundle".to_owned(),
        source_id: "sensor:cam-front".to_owned(),
        capture_interval: Some(CaptureInterval::new(TimestampNs(10), TimestampNs(20))?),
        spatial_scope: Some("zone:entryway".to_owned()),
        privacy_class: "private:property".to_owned(),
        applied_transform: None,
        availability: HandleAvailability::Available,
        retention_until: TimestampNs(1_000),
        required_capabilities: levels
            .iter()
            .map(|level| {
                (
                    *level,
                    BTreeSet::from([format!("capability:hydrate:h{}", level.ordinal())]),
                )
            })
            .collect(),
        estimated_costs: costs,
        levels,
        laboratory_access: LaboratoryAccess::QualificationOrDebugGrant,
        debug_capability: Some("capability:hydrate:debug".to_owned()),
        derivative_handles: BTreeSet::new(),
        published_at: TimestampNs(1),
    })?;

    let mut catalog = ReferenceHydrationCatalog::new();
    catalog.register_descriptor(handle.clone())?;
    for level in [HydrationLevel::H0, HydrationLevel::H1, HydrationLevel::H2] {
        let artifact = HydrationArtifact::publish(
            level,
            "application/fss+cbor",
            format!("redacted-{}-payload", level.as_str()).into_bytes(),
            [handle.subject_digest],
            Completeness::Complete,
            None,
        )?;
        catalog.register_artifact(&handle.handle_id, handle.descriptor_digest, artifact)?;
    }
    catalog.bind_source_object(
        &handle.handle_id,
        handle.descriptor_digest,
        source_root,
        &store,
    )?;
    let h4_expansion = build_h4_expansion(&handle)?;
    catalog.register_artifact(
        &handle.handle_id,
        handle.descriptor_digest,
        h4_expansion.to_hydration_artifact(None)?,
    )?;

    Ok(FullLadderFixture {
        catalog,
        store,
        handle,
        source_root,
        h4_expansion,
    })
}

fn make_request(
    handle: &SemanticHandle,
    level: HydrationLevel,
    purpose: HydrationPurpose,
    continuation: Option<fss_core::ContinuationCursor>,
    issued_at: TimestampNs,
) -> TestResult<HydrationRequest> {
    let mut caps: BTreeSet<String> = handle
        .required_capabilities
        .values()
        .flatten()
        .cloned()
        .collect();
    if let Some(debug_cap) = &handle.debug_capability {
        caps.insert(debug_cap.clone());
    }
    Ok(HydrationRequest::publish(HydrationRequestSpec {
        contract_basis: handle.contract_basis.clone(),
        session_id: SessionId::parse("session:fss-210")?,
        handle_id: handle.handle_id.clone(),
        expected_descriptor_digest: handle.descriptor_digest,
        expected_subject_digest: handle.subject_digest,
        anchor: handle.anchor.clone(),
        requested_level: level,
        allow_lower_level: false,
        available_capabilities: caps,
        authorized_privacy_classes: BTreeSet::from([handle.privacy_class.clone()]),
        budget: level_cost(HydrationLevel::H4)?,
        purpose,
        continuation,
        issued_at,
    })?)
}

fn reseal(request: &mut HydrationRequest) {
    request.request_digest = request.computed_digest();
    request.request_id = format!("hydration-request:{}", request.request_digest);
}

fn run_full_ladder_digest() -> TestResult<ContentDigest> {
    let mut f = full_ladder_fixture()?;
    let mut transcript = Vec::new();

    // H0 -> H1 -> H2 -> H3 (live source) -> H4 (quarantined lab expansion)
    let r0 = make_request(
        &f.handle,
        HydrationLevel::H0,
        HydrationPurpose::Routine,
        None,
        TimestampNs(10),
    )?;
    let resp0 = f.catalog.hydrate(&r0, TimestampNs(20))?;
    resp0.validate_for(&r0, &f.handle)?;
    assert_eq!(resp0.receipt.delivered_level, Some(HydrationLevel::H0));
    let c0 = resp0
        .receipt
        .continuation
        .clone()
        .ok_or("missing H0->H1 continuation")?;
    assert_eq!(c0.position, 1);
    assert_eq!(c0.expires_at, f.handle.retention_until);
    transcript.extend_from_slice(resp0.receipt.receipt_digest.to_text().as_bytes());

    let r1 = make_request(
        &f.handle,
        HydrationLevel::H1,
        HydrationPurpose::Routine,
        Some(c0.clone()),
        TimestampNs(21),
    )?;
    let resp1 = f.catalog.hydrate(&r1, TimestampNs(22))?;
    resp1.validate_for(&r1, &f.handle)?;
    assert_eq!(resp1.receipt.delivered_level, Some(HydrationLevel::H1));
    let c1 = resp1
        .receipt
        .continuation
        .clone()
        .ok_or("missing H1->H2 continuation")?;
    assert_eq!(c1.position, 2);
    assert_eq!(c1.predecessor_digest, Some(c0.cursor_digest));
    transcript.extend_from_slice(resp1.receipt.receipt_digest.to_text().as_bytes());

    let r2 = make_request(
        &f.handle,
        HydrationLevel::H2,
        HydrationPurpose::Routine,
        Some(c1.clone()),
        TimestampNs(23),
    )?;
    let resp2 = f.catalog.hydrate(&r2, TimestampNs(24))?;
    resp2.validate_for(&r2, &f.handle)?;
    assert_eq!(resp2.receipt.delivered_level, Some(HydrationLevel::H2));
    let c2 = resp2
        .receipt
        .continuation
        .clone()
        .ok_or("missing H2->H3 continuation")?;
    assert_eq!(c2.position, 3);
    assert_eq!(c2.predecessor_digest, Some(c1.cursor_digest));
    transcript.extend_from_slice(resp2.receipt.receipt_digest.to_text().as_bytes());

    // H3 must come from live PublishedSourceReader (zero payload caching in catalog).
    let cached_before_h3 = f.catalog.stored_payload_bytes();
    let r3 = make_request(
        &f.handle,
        HydrationLevel::H3,
        HydrationPurpose::Routine,
        Some(c2.clone()),
        TimestampNs(25),
    )?;
    let resp3 = f
        .catalog
        .hydrate_from_source(&r3, &f.store, TimestampNs(26))?;
    resp3.validate_for(&r3, &f.handle)?;
    assert_eq!(resp3.receipt.delivered_level, Some(HydrationLevel::H3));
    assert_eq!(f.catalog.stored_payload_bytes(), cached_before_h3);
    let art3 = resp3.artifact.as_ref().ok_or("missing H3 artifact")?;
    assert_eq!(art3.payload, SOURCE_BYTES);
    assert_eq!(art3.content_type, SOURCE_OBJECT_CONTENT_TYPE);
    assert!(art3.proof_roots.contains(&f.source_root));
    let c3 = resp3
        .receipt
        .continuation
        .clone()
        .ok_or("missing H3->H4 continuation")?;
    assert_eq!(c3.position, 4);
    assert_eq!(c3.predecessor_digest, Some(c2.cursor_digest));
    transcript.extend_from_slice(resp3.receipt.receipt_digest.to_text().as_bytes());

    // H4 requires Qualification/Debugging purpose and terminates the ladder (continuation == None).
    let r4 = make_request(
        &f.handle,
        HydrationLevel::H4,
        HydrationPurpose::Qualification,
        Some(c3.clone()),
        TimestampNs(27),
    )?;
    let resp4 = f.catalog.hydrate(&r4, TimestampNs(28))?;
    resp4.validate_for(&r4, &f.handle)?;
    assert_eq!(resp4.receipt.delivered_level, Some(HydrationLevel::H4));
    assert!(resp4.receipt.continuation.is_none());
    transcript.extend_from_slice(resp4.receipt.receipt_digest.to_text().as_bytes());

    // Every consumed cursor refuses replay.
    assert_eq!(
        f.catalog.hydrate(&r1, TimestampNs(29)),
        Err(HydrationError::ContinuationAlreadyConsumed)
    );
    assert_eq!(
        f.catalog.hydrate(&r2, TimestampNs(29)),
        Err(HydrationError::ContinuationAlreadyConsumed)
    );
    assert!(matches!(
        f.catalog
            .hydrate_from_source(&r3, &f.store, TimestampNs(29)),
        Err(SourceHydrationError::Hydration(
            HydrationError::ContinuationAlreadyConsumed
        ))
    ));
    assert_eq!(
        f.catalog.hydrate(&r4, TimestampNs(29)),
        Err(HydrationError::ContinuationAlreadyConsumed)
    );

    Ok(ContentDigest::sha256(&transcript))
}

#[test]
fn fss210_progressive_h0_h1_h2_h3_h4_cursor_ladder() -> TestResult {
    let start = Instant::now();
    let digest = run_full_ladder_digest()?;

    // Verify cross-session, tampered witness, and expired cursor refusals.
    let mut f = full_ladder_fixture()?;
    let r0 = make_request(
        &f.handle,
        HydrationLevel::H0,
        HydrationPurpose::Routine,
        None,
        TimestampNs(10),
    )?;
    let cursor = f
        .catalog
        .hydrate(&r0, TimestampNs(20))?
        .receipt
        .continuation
        .ok_or("missing continuation")?;

    let mut cross = make_request(
        &f.handle,
        HydrationLevel::H1,
        HydrationPurpose::Routine,
        Some(cursor.clone()),
        TimestampNs(21),
    )?;
    cross.session_id = SessionId::parse("session:intruder")?;
    reseal(&mut cross);
    assert_eq!(
        f.catalog.hydrate(&cross, TimestampNs(22)),
        Err(HydrationError::ContinuationCrossSession)
    );

    let mut tampered = cursor.clone();
    tampered.selection_witness = ContentDigest::sha256(b"forged-witness");
    tampered.cursor_digest = tampered.computed_digest();
    tampered.cursor_id = format!("continuation:{}", tampered.cursor_digest);
    let r_tampered = make_request(
        &f.handle,
        HydrationLevel::H1,
        HydrationPurpose::Routine,
        Some(tampered),
        TimestampNs(21),
    )?;
    assert_eq!(
        f.catalog.hydrate(&r_tampered, TimestampNs(22)),
        Err(HydrationError::ContinuationUnissued)
    );

    let r_expired_cursor = make_request(
        &f.handle,
        HydrationLevel::H1,
        HydrationPurpose::Routine,
        Some(cursor),
        TimestampNs(21),
    )?;
    assert_eq!(
        f.catalog.hydrate(&r_expired_cursor, TimestampNs(1_000)),
        Err(HydrationError::ContinuationExpired)
    );

    let r_expired_handle = make_request(
        &f.handle,
        HydrationLevel::H1,
        HydrationPurpose::Routine,
        None,
        TimestampNs(21),
    )?;
    let resp_expired = f.catalog.hydrate(&r_expired_handle, TimestampNs(1_000))?;
    assert!(resp_expired.artifact.is_none());
    assert_eq!(
        resp_expired.receipt.availability,
        HandleAvailability::Expired
    );

    emit_caplog(
        "fss210_progressive_h0_h1_h2_h3_h4_cursor_ladder",
        &["FSS-210", "INV-086"],
        9,
        digest,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn fss210_inv_086_non_rebinding_and_monotonic_availability_lifecycle() -> TestResult {
    let start = Instant::now();
    let mut f = full_ladder_fixture()?;

    // INV-086: attempting to rebind an existing handle_id to replacement evidence MUST fail closed.
    let mut rebound = f.handle.clone();
    rebound.anchor.commit_sequence += 1;
    rebound.published_at = TimestampNs(20);
    rebound.subject_digest = ContentDigest::sha256(b"replacement-evidence-bytes");
    rebound.descriptor_digest = rebound.computed_descriptor_digest();
    assert_eq!(
        f.catalog.register_descriptor(rebound),
        Err(HydrationError::HandleRebound)
    );

    // Supersede to Deleted: stale request fails with StaleAnchor, current returns typed Deleted.
    let mut deleted = f.handle.clone();
    deleted.anchor.commit_sequence += 1;
    deleted.published_at = TimestampNs(30);
    deleted.availability = HandleAvailability::Deleted;
    deleted.descriptor_digest = deleted.computed_descriptor_digest();
    f.catalog.register_descriptor(deleted.clone())?;

    let stale_req = make_request(
        &f.handle,
        HydrationLevel::H0,
        HydrationPurpose::Routine,
        None,
        TimestampNs(35),
    )?;
    assert_eq!(
        f.catalog.hydrate(&stale_req, TimestampNs(40)),
        Err(HydrationError::Contract(ContractError::StaleAnchor))
    );

    let del_req = make_request(
        &deleted,
        HydrationLevel::H0,
        HydrationPurpose::Routine,
        None,
        TimestampNs(35),
    )?;
    let del_resp = f.catalog.hydrate(&del_req, TimestampNs(40))?;
    assert!(del_resp.artifact.is_none());
    assert_eq!(del_resp.receipt.availability, HandleAvailability::Deleted);
    assert!(
        !del_resp
            .receipt
            .invalidators
            .iter()
            .any(|inv| inv.starts_with("explicit-downgrade"))
    );

    // Resurrection from Deleted -> Available MUST fail closed.
    let mut resurrected = deleted.clone();
    resurrected.anchor.commit_sequence += 1;
    resurrected.published_at = TimestampNs(50);
    resurrected.availability = HandleAvailability::Available;
    resurrected.descriptor_digest = resurrected.computed_descriptor_digest();
    assert_eq!(
        f.catalog.register_descriptor(resurrected),
        Err(HydrationError::Contract(ContractError::GenerationConflict))
    );

    emit_caplog(
        "fss210_inv_086_non_rebinding_and_monotonic_availability_lifecycle",
        &["FSS-210", "INV-086"],
        5,
        del_resp.receipt.receipt_digest,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn fss210_capability_privacy_budget_downgrade_and_h4_quarantine() -> TestResult {
    let start = Instant::now();
    let mut f = full_ladder_fixture()?;

    // 1. Missing capability refused.
    let mut no_cap = make_request(
        &f.handle,
        HydrationLevel::H2,
        HydrationPurpose::Routine,
        None,
        TimestampNs(10),
    )?;
    no_cap
        .available_capabilities
        .remove("capability:hydrate:h2");
    reseal(&mut no_cap);
    assert_eq!(
        f.catalog.hydrate(&no_cap, TimestampNs(20)),
        Err(HydrationError::CapabilityDenied)
    );

    // 2. Missing privacy class refused even past retention expiry.
    let mut no_priv = make_request(
        &f.handle,
        HydrationLevel::H0,
        HydrationPurpose::Routine,
        None,
        TimestampNs(10),
    )?;
    no_priv.authorized_privacy_classes.clear();
    reseal(&mut no_priv);
    assert_eq!(
        f.catalog.hydrate(&no_priv, TimestampNs(1_000)),
        Err(HydrationError::PrivacyDenied)
    );

    // 3. Tight budget (H1-sized) requesting H3: strict mode refuses BudgetExceeded, downgrade mode
    // delivers H1 with Completeness::Partial and explicit-downgrade:H3-to-H1 invalidator.
    let mut tight_strict = make_request(
        &f.handle,
        HydrationLevel::H3,
        HydrationPurpose::Routine,
        None,
        TimestampNs(10),
    )?;
    tight_strict.budget = level_cost(HydrationLevel::H1)?;
    tight_strict.allow_lower_level = false;
    reseal(&mut tight_strict);
    assert!(matches!(
        f.catalog
            .hydrate_from_source(&tight_strict, &f.store, TimestampNs(20)),
        Err(SourceHydrationError::Hydration(
            HydrationError::BudgetExceeded
        ))
    ));

    let mut tight_downgrade = tight_strict;
    tight_downgrade.allow_lower_level = true;
    reseal(&mut tight_downgrade);
    let downgraded = f
        .catalog
        .hydrate_from_source(&tight_downgrade, &f.store, TimestampNs(20))?;
    assert_eq!(downgraded.receipt.delivered_level, Some(HydrationLevel::H1));
    assert_eq!(downgraded.receipt.completeness, Completeness::Partial);
    assert!(
        downgraded
            .receipt
            .invalidators
            .contains("explicit-downgrade:H3-to-H1")
    );

    // 4. H4 routine access refused; Qualification delivers quarantined H4 expansion.
    let h4_routine = make_request(
        &f.handle,
        HydrationLevel::H4,
        HydrationPurpose::Routine,
        None,
        TimestampNs(10),
    )?;
    assert_eq!(
        f.catalog.hydrate(&h4_routine, TimestampNs(20)),
        Err(HydrationError::LaboratoryGrantRequired)
    );
    assert!(!f.h4_expansion.is_production_safe());
    assert!(!f.h4_expansion.may_claim_authority());
    assert!(!f.h4_expansion.may_authorize_effects());
    assert!(f.h4_expansion.is_quarantined());

    emit_caplog(
        "fss210_capability_privacy_budget_downgrade_and_h4_quarantine",
        &["FSS-210", "DEP-CLASS-F4", "INV-022"],
        6,
        downgraded.receipt.receipt_digest,
        start.elapsed().as_millis(),
    );
    Ok(())
}

struct SubstitutingReader {
    calls: Cell<usize>,
    payload: Vec<u8>,
}

impl PublishedSourceReader for SubstitutingReader {
    fn read_published_source(
        &self,
        _publication_root: ContentDigest,
        _subject_digest: ContentDigest,
        _max_payload_bytes: u64,
    ) -> Result<Vec<u8>, SourceHydrationError> {
        self.calls.set(self.calls.get() + 1);
        Ok(self.payload.clone())
    }
}

#[test]
fn fss210_live_source_custody_binding_and_mismatch_cursor_survival() -> TestResult {
    let start = Instant::now();
    let mut f = full_ladder_fixture()?;

    // 1. Registering a separately cached H3 artifact when a source binding exists MUST fail closed.
    let bypass = HydrationArtifact::publish(
        HydrationLevel::H3,
        SOURCE_OBJECT_CONTENT_TYPE,
        SOURCE_BYTES.to_vec(),
        [f.handle.subject_digest, f.handle.descriptor_digest],
        Completeness::Complete,
        None,
    )?;
    assert_eq!(
        f.catalog
            .register_artifact(&f.handle.handle_id, f.handle.descriptor_digest, bypass),
        Err(HydrationError::Contract(ContractError::DigestMismatch))
    );

    // 2. Advance H0 -> H1 -> H2, then attempt H3 with a substituting reader: fails SourceMismatch
    // AND leaves cursor unconsumed so retry with authentic InMemoryObjectStore succeeds!
    let r2 = make_request(
        &f.handle,
        HydrationLevel::H2,
        HydrationPurpose::Routine,
        None,
        TimestampNs(10),
    )?;
    let c2 = f
        .catalog
        .hydrate(&r2, TimestampNs(20))?
        .receipt
        .continuation
        .ok_or("missing H2->H3 cursor")?;
    let r3 = make_request(
        &f.handle,
        HydrationLevel::H3,
        HydrationPurpose::Routine,
        Some(c2.clone()),
        TimestampNs(21),
    )?;
    let bad_reader = SubstitutingReader {
        calls: Cell::new(0),
        payload: b"tampered-source-bytes".to_vec(),
    };
    assert!(matches!(
        f.catalog
            .hydrate_from_source(&r3, &bad_reader, TimestampNs(22)),
        Err(SourceHydrationError::SourceMismatch)
    ));
    assert_eq!(bad_reader.calls.get(), 1);
    assert!(
        !f.catalog
            .issued_cursor(&c2.cursor_digest)
            .ok_or("cursor disappeared")?
            .consumed
    );
    let ok_h3 = f
        .catalog
        .hydrate_from_source(&r3, &f.store, TimestampNs(23))?;
    assert_eq!(
        ok_h3.artifact.as_ref().ok_or("missing H3")?.payload,
        SOURCE_BYTES
    );

    // 3. Missing publication root refuses with Object(_), and a valid published root that does not
    // reach `subject_digest` refuses with NotReachable.
    let empty_store = InMemoryObjectStore::new(ObjectLimits::new(8, 8_192));
    assert!(matches!(
        empty_store.read_published_source(f.source_root, f.handle.subject_digest, 4_096),
        Err(SourceHydrationError::Object(_))
    ));
    let unrelated_leaf = f.store.put_verified(b"unrelated-published-leaf")?;
    let unrelated_root = f
        .store
        .publish_manifest(ObjectManifest::new("source", [unrelated_leaf], None)?)?
        .root;
    assert!(matches!(
        f.store
            .read_published_source(unrelated_root, f.handle.subject_digest, 4_096),
        Err(SourceHydrationError::NotReachable)
    ));

    emit_caplog(
        "fss210_live_source_custody_binding_and_mismatch_cursor_survival",
        &["FSS-210", "INV-086"],
        5,
        ok_h3.receipt.receipt_digest,
        start.elapsed().as_millis(),
    );
    Ok(())
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> TestResult<Self> {
        for seq in 0..100 {
            let path = std::env::temp_dir().join(format!(
                "fss-210-hydration-{label}-{}-{seq}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("tempdir bound exhausted".into())
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn fss210_deployment_h0_h1_h2_epistemic_preservation_and_redaction() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("deploy-h0-h1-h2")?;
    let root = dir.0.join("deployment");
    let site = "site:fss-210-deploy";
    let principal = "principal:fss-210-deploy";
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:fss-210-deploy".to_owned(),
        operation_id: OperationId::parse("operation:fss-210-deploy")?,
        principal: principal.to_owned(),
        capabilities: vec!["ADP-REPLAY-001".to_owned()],
        deadline: None,
        priority: 10,
        budgets: event_hydration_cost(HydrationLevel::H1)?,
        privacy_scope: "privacy:internal".to_owned(),
        retention_scope: "retention:test".to_owned(),
        anchor_universe: ContentDigest::sha256(site.as_bytes()),
        generation: 1,
    })?;
    let cx = ReplayCx::from_context_authority(&authority, root.clone())?;
    let mut deployment = ReferenceDeployment::open(&root, site, &cx)?;
    deployment.stage_payload(SOURCE_BYTES)?;
    deployment.stage_payload(b"contradicting-sensor-observation")?;

    let event = EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id: EventId::parse("event:fss-210-contradictory")?,
        revision: 1,
        supersedes: None,
        state: EventState::Indeterminate,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::new(TimestampNs(100), TimestampNs(200))?,
        uncertainty_reason: Some("Conflicting sensors; absence not certifiable".to_owned()),
        zone_ids: vec!["zone:porch".to_owned()],
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.1, 0.9)?,
        evidence: vec![
            EventEvidence {
                digest: ContentDigest::sha256(SOURCE_BYTES),
                class: EvidenceClass::Assertion,
                failure_domain: "sensor:porch-a".to_owned(),
                supports: true,
                relation: EvidenceEdgeRelation::Supports,
                capsule_digest: None,
                identity_digest: None,
            },
            EventEvidence {
                digest: ContentDigest::sha256(b"contradicting-sensor-observation"),
                class: EvidenceClass::Assertion,
                failure_domain: "sensor:porch-b".to_owned(),
                supports: false,
                relation: EvidenceEdgeRelation::Contradicts,
                capsule_digest: None,
                identity_digest: None,
            },
        ],
        model_receipts: Vec::new(),
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"fss-210:policy"),
            fingerprint: ContentDigest::sha256(b"fss-210:decision"),
            abstained: true,
            abstention_reason: Some("Contradictory sensors block escalation".to_owned()),
        },
    };
    deployment.publish_event(
        &ReferencePolicyDecision {
            event: event.clone(),
            action: ReferencePolicyAction::Hold,
        },
        &cx,
    )?;
    drop(deployment);

    let reader = ImmutableRetainedSource::open(
        &root,
        ImmutableRetainedReadLimits {
            snapshot: OrientLimits::default(),
            max_read_bytes: MAX_EVENT_HYDRATION_READ_BYTES,
            max_read_objects: MAX_EVENT_HYDRATION_READ_OBJECTS,
        },
        &cx,
    )?;
    reader.revalidate()?;
    let snapshot = reader.snapshot().clone();
    let orientation = orient_deployment(
        &snapshot,
        &OrientRequest {
            view: AgentView::Brief,
            principal: PrincipalId::parse(principal)?,
            budget_tokens: None,
        },
        &OrientLimits::default(),
    )?;

    // H0 + H1 via build_event_hydration_catalog: preserve contradictions, never leak private bytes.
    let mut built = build_event_hydration_catalog(
        &snapshot,
        &orientation,
        &event.event_id,
        event.revision_digest(),
        TimestampNs(10_000),
    )?;
    let req_h0 = HydrationRequest::publish(HydrationRequestSpec {
        contract_basis: built.descriptor.contract_basis.clone(),
        session_id: SessionId::parse("session:fss-210-deploy")?,
        handle_id: built.descriptor.handle_id.clone(),
        expected_descriptor_digest: built.descriptor.descriptor_digest,
        expected_subject_digest: built.descriptor.subject_digest,
        anchor: built.descriptor.anchor.clone(),
        requested_level: HydrationLevel::H0,
        allow_lower_level: false,
        available_capabilities: BTreeSet::from([
            EVENT_HYDRATION_CAPABILITY.to_owned(),
            EVENT_HYDRATION_QUERY_CAPABILITY.to_owned(),
        ]),
        authorized_privacy_classes: BTreeSet::from(["private:property".to_owned()]),
        budget: event_hydration_cost(HydrationLevel::H1)?,
        purpose: HydrationPurpose::Routine,
        continuation: None,
        issued_at: built.descriptor.published_at,
    })?;
    let resp_h0 = built
        .catalog
        .hydrate(&req_h0, built.descriptor.published_at)?;
    let art_h0 = resp_h0.artifact.as_ref().ok_or("missing H0")?;
    assert!(
        !art_h0
            .payload
            .windows(SOURCE_BYTES.len())
            .any(|w| w == SOURCE_BYTES),
        "raw private source bytes leaked into H0"
    );

    let mut req_h1 = req_h0.clone();
    req_h1.requested_level = HydrationLevel::H1;
    req_h1.continuation = resp_h0.receipt.continuation.clone();
    reseal(&mut req_h1);
    let resp_h1 = built
        .catalog
        .hydrate(&req_h1, built.descriptor.published_at)?;
    let art_h1 = resp_h1.artifact.as_ref().ok_or("missing H1")?;
    assert!(
        !art_h1
            .payload
            .windows(SOURCE_BYTES.len())
            .any(|w| w == SOURCE_BYTES),
        "raw private source bytes leaked into H1"
    );
    assert!(
        built
            .explanation
            .cells
            .iter()
            .any(|cell| !cell.contradictions().is_empty()),
        "contradictions disappeared during H1 compilation"
    );

    // H2 redacted graph neighborhood via build_event_h2_graph_neighborhood: verified & secret-free.
    let h2 = build_event_h2_graph_neighborhood(
        &snapshot,
        &orientation,
        &event.event_id,
        event.revision_digest(),
        "grant:fss-210:h2",
        TimestampNs(10_000),
    )?;
    assert_eq!(
        h2.applied_redaction_transform(),
        RedactionTransform::GraphNeighborhoodRedact.as_str()
    );
    assert_eq!(h2.privacy_class(), H2PrivacyClass::PrivateProperty.as_str());
    assert!(matches!(
        h2.artifact_kind(),
        DecisionArtifactKind::GraphNeighborhood(_)
    ));
    let h2_bytes = h2.to_canonical_bytes()?;
    assert!(
        !h2_bytes
            .windows(SOURCE_BYTES.len())
            .any(|w| w == SOURCE_BYTES),
        "raw private source bytes leaked into H2"
    );

    let mut enc = fss_core::CanonicalEncoder::new();
    resp_h0.receipt.receipt_digest.encode_canonical(&mut enc);
    resp_h1.receipt.receipt_digest.encode_canonical(&mut enc);
    h2.artifact_digest().encode_canonical(&mut enc);
    emit_caplog(
        "fss210_deployment_h0_h1_h2_epistemic_preservation_and_redaction",
        &["FSS-210", "INV-086"],
        4,
        ContentDigest::sha256(&enc.finish()),
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn fss210_deterministic_replay_produces_identical_digests() -> TestResult {
    let start = Instant::now();
    let first = run_full_ladder_digest()?;
    let second = run_full_ladder_digest()?;
    assert_eq!(
        first, second,
        "FSS-210 H0..H4 progressive hydration must replay bit-identically"
    );
    emit_caplog(
        "fss210_deterministic_replay_produces_identical_digests",
        &["FSS-210"],
        2,
        first,
        start.elapsed().as_millis(),
    );
    Ok(())
}
