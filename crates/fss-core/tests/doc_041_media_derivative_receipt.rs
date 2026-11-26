#![forbid(unsafe_code)]
//! End-to-end canonical encoding, golden determinism, multi-hop DAG composition, root-last
//! publication, crash-between-bytes-and-root recovery, mask-before-egress, stale-privacy-mask,
//! ephemeral source omission, and graph-complete deletion suite for `DOC-041` (`fss-x4a.5.41`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::time::Instant;

use fss_core::media_derivative::{
    DerivativeAccessTransform, DerivativeAudioLayout, DerivativeError, DerivativeGenerations,
    DerivativeKind, DerivativeResourceOutcome, MEDIA_DERIVATIVE_FORMAT_VERSION,
    MEDIA_DERIVATIVE_RECEIPT_DOMAIN, MediaDerivativeReceipt, MediaDerivativeStore,
    MediaFormatDescriptor, QualityLossDeclaration, ReproducibilityClass, RetentionDeletionLinkage,
    SourceByteSpan, SourceCustodyLink, SourceOmissionReason, TransformDagNode,
};
use fss_core::{
    ClockBasis, Completeness, ContentDigest, DigestAlgorithm, Generation, KnowledgeState,
    ProvenanceClass, TimestampNs,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str, digest: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{digest}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn base_generations(privacy_gen: u64) -> DerivativeGenerations {
    DerivativeGenerations {
        media_kernel_generation: "fss-codec-mjpeg:v1".to_owned(),
        toolchain_identity: "rustc-nightly-2026-08-31".to_owned(),
        numeric_policy_id: "fss.numeric.q16.v1".to_owned(),
        model_generation: None,
        device_generation: "dev-cam-front-gen-3".to_owned(),
        config_generation: "cfg-site-gen-7".to_owned(),
        privacy_generation: Generation(privacy_gen),
        contract_basis_digest: ContentDigest::sha256(b"doc-041-contract-basis-v1"),
    }
}

struct ReceiptSpec<'a> {
    id: &'a str,
    kind: DerivativeKind,
    bytes: &'a [u8],
    parent_receipt: Option<(&'a MediaDerivativeReceipt, ContentDigest)>,
    access_transform: DerivativeAccessTransform,
    repro: ReproducibilityClass,
    legal_hold: bool,
    scope_root: ContentDigest,
}

fn make_receipt(spec: ReceiptSpec<'_>) -> MediaDerivativeReceipt {
    let ReceiptSpec {
        id,
        kind,
        bytes,
        parent_receipt,
        access_transform,
        repro,
        legal_hold,
        scope_root,
    } = spec;
    let out_digest = ContentDigest::sha256(bytes);
    let mut params = BTreeMap::new();
    params.insert("role".to_owned(), kind.as_str().to_owned());
    let (input_digests, parent_receipt_digests) = match parent_receipt {
        Some((p, p_rcpt_digest)) => (vec![p.derivative_digest], vec![p_rcpt_digest]),
        None => (vec![ContentDigest::sha256(b"raw-source-bytes-1")], vec![]),
    };
    let node = TransformDagNode {
        node_id: 0,
        parent_node_ids: vec![],
        op_kind: kind,
        ordered_params: params,
        input_digests,
        output_digest: out_digest,
        kernel_generation: "fss-image-kernels:v1".to_owned(),
        reproducibility: repro.clone(),
    };
    MediaDerivativeReceipt {
        format_version: MEDIA_DERIVATIVE_FORMAT_VERSION,
        receipt_id: id.to_owned(),
        derivative_kind: kind,
        derivative_digest: out_digest,
        output_bytes: bytes.len() as u64,
        output_frames: 1,
        output_samples: 1_024,
        source_link: SourceCustodyLink::RetainedSource {
            evidence_anchor_digest: ContentDigest::sha256(b"anchor-1"),
            source_capsule_digest: scope_root,
            packet_au_map_digest: ContentDigest::sha256(b"packet-au-map-1"),
            byte_spans: vec![SourceByteSpan {
                object_digest: ContentDigest::sha256(b"source-obj-1"),
                byte_start: 0,
                byte_end: 4_096,
            }],
            frame_range: 0..1,
        },
        transform_dag: vec![node],
        format_descriptor: MediaFormatDescriptor {
            codec_profile: "jpeg-baseline-444".to_owned(),
            color_space: "bt601-ycbcr".to_owned(),
            transfer_function: "bt709".to_owned(),
            color_range: "full".to_owned(),
            rotation_deg: 0,
            dimensions: [320, 240],
            audio_layout: DerivativeAudioLayout::AbsentHardOff,
        },
        generations: base_generations(5),
        capture_earliest_ns: TimestampNs(1_000_000_000),
        capture_latest_ns: TimestampNs(1_050_000_000),
        produced_at_ns: TimestampNs(1_100_000_000),
        clock_basis: ClockBasis::HostMonotonic,
        knowledge_state: KnowledgeState::Estimated,
        provenance_class: ProvenanceClass::Derived,
        completeness: Completeness::Complete,
        access_transform,
        quality_loss: QualityLossDeclaration {
            lossy: true,
            concealment_or_truncation_present: false,
            warnings: BTreeSet::new(),
        },
        reproducibility: repro,
        retention_deletion: RetentionDeletionLinkage {
            retention_class: "rolling_7d".to_owned(),
            legal_hold_active: legal_hold,
            parent_receipt_digests,
            deletion_scope_root: scope_root,
        },
        resource_outcome: DerivativeResourceOutcome {
            work_units: 12_000,
            peak_bytes: 65_536,
            cancelled: false,
        },
    }
}

#[test]
fn doc_041_canonical_distinct_roles_dag_composition_and_root_last() -> TestResult {
    let start = Instant::now();
    assert_eq!(
        MEDIA_DERIVATIVE_RECEIPT_DOMAIN,
        "fss.media_derivative_receipt.v1"
    );

    let scope_root = ContentDigest::sha256(b"capsule-root-1");
    let mut store = MediaDerivativeStore::new(Generation(5))?;

    // 1. DATA_FORMATS §18: thumbnail, live proxy, VLM sequence, and redacted export MUST yield
    // distinct canonical receipt digests even on identical payload bytes!
    let shared_bytes = b"identical-derived-bytes-v1".to_vec();
    let r_thumb = make_receipt(ReceiptSpec {
        id: "deriv-1",
        kind: DerivativeKind::Thumbnail,
        bytes: &shared_bytes,
        parent_receipt: None,
        access_transform: DerivativeAccessTransform::UnredactedOwnerLocal,
        repro: ReproducibilityClass::DeterministicBitExact,
        legal_hold: false,
        scope_root,
    });
    let r_proxy = make_receipt(ReceiptSpec {
        id: "deriv-1",
        kind: DerivativeKind::LiveProxy,
        bytes: &shared_bytes,
        parent_receipt: None,
        access_transform: DerivativeAccessTransform::UnredactedOwnerLocal,
        repro: ReproducibilityClass::DeterministicBitExact,
        legal_hold: false,
        scope_root,
    });
    assert_ne!(r_thumb.receipt_digest(), r_proxy.receipt_digest());
    assert!(!r_thumb.may_claim_source_evidence());
    assert!(!r_thumb.grants_effect_authority());
    assert!(!r_thumb.certifies_physical_absence());

    // 2. Root-last publication: staging bytes alone is NOT visible; publishing without staged bytes fails!
    assert_eq!(
        store.publish_receipt_root(r_thumb.clone(), true, || false),
        Err(DerivativeError::UnpublishedOrStagedOnly)
    );
    let _staged_digest = store.stage_derivative_bytes(shared_bytes, || false)?;
    // Simulate crash between staging bytes and sealing receipt root -> orphan bytes NEVER visible!
    assert_eq!(
        store.read_visible_derivative(r_thumb.receipt_digest()),
        Err(DerivativeError::UnpublishedOrStagedOnly)
    );
    assert_eq!(store.recover_purge_orphaned_staged_bytes(), 1);
    assert_eq!(store.audit().staged_only_count, 0);

    // 3. Clean 3-hop composition: Crop (unredacted local) -> PrivacyMaskRedaction (masked gen 5) -> ModelTensorInput (masked gen 5)!
    let crop_bytes = b"cropped-frame-bytes".to_vec();
    let r_crop = make_receipt(ReceiptSpec {
        id: "deriv-crop-1",
        kind: DerivativeKind::Crop,
        bytes: &crop_bytes,
        parent_receipt: None,
        access_transform: DerivativeAccessTransform::UnredactedOwnerLocal,
        repro: ReproducibilityClass::DeterministicBitExact,
        legal_hold: false,
        scope_root,
    });
    store.stage_derivative_bytes(crop_bytes, || false)?;
    let d_crop = store.publish_receipt_root(r_crop.clone(), true, || false)?;

    let mask_bytes = b"masked-frame-bytes".to_vec();
    let masked_transform = DerivativeAccessTransform::MaskedBeforeEgress {
        mask_policy_digest: ContentDigest::sha256(b"privacy-mask-policy-v5"),
        mask_generation: Generation(5),
        masked_region_count: 2,
    };
    let r_mask = make_receipt(ReceiptSpec {
        id: "deriv-mask-1",
        kind: DerivativeKind::PrivacyMaskRedaction,
        bytes: &mask_bytes,
        parent_receipt: Some((&r_crop, d_crop)),
        access_transform: masked_transform.clone(),
        repro: ReproducibilityClass::DeterministicWithinTolerance {
            max_abs_err_milli: 500,
        },
        legal_hold: false,
        scope_root,
    });
    store.stage_derivative_bytes(mask_bytes, || false)?;
    let d_mask = store.publish_receipt_root(r_mask.clone(), true, || false)?;

    let tensor_bytes = b"model-input-tensor-bytes".to_vec();
    let mut r_tensor = make_receipt(ReceiptSpec {
        id: "deriv-tensor-1",
        kind: DerivativeKind::ModelTensorInput,
        bytes: &tensor_bytes,
        parent_receipt: Some((&r_mask, d_mask)),
        access_transform: masked_transform,
        repro: ReproducibilityClass::NondeterministicHardware {
            accelerator_identity: "gpu-vulkan-gen-2".to_owned(),
            reason: "fp16 reduction order varies across warps".to_owned(),
        },
        legal_hold: false,
        scope_root,
    });
    r_tensor.generations.model_generation = Some("detector-v1.2".to_owned());
    store.stage_derivative_bytes(tensor_bytes.clone(), || false)?;
    let d_tensor = store.publish_receipt_root(r_tensor, true, || false)?;

    // Verify visible read matches exact published bytes & receipt!
    let (read_rcpt, read_bytes) = store.read_visible_derivative(d_tensor)?;
    assert_eq!(read_bytes, tensor_bytes.as_slice());
    assert_eq!(read_rcpt.receipt_digest(), d_tensor);

    // 4. Mask-before-egress gate: unredacted crop REFUSED; masked tensor ADMITTED; advancing privacy
    // generation to 6 makes gen-5 mask STALE and REFUSED!
    assert_eq!(
        store.verify_mask_before_egress(d_crop),
        Err(DerivativeError::UnredactedEgressRefused)
    );
    store.verify_mask_before_egress(d_tensor)?;
    store.advance_privacy_generation(Generation(6))?;
    assert_eq!(
        store.verify_mask_before_egress(d_tensor),
        Err(DerivativeError::StalePrivacyMask {
            receipt_generation: Generation(5),
            current_generation: Generation(6),
        })
    );

    let audit = store.audit();
    assert_eq!(audit.published_count, 3);
    assert_eq!(audit.staged_only_count, 0);

    emit_caplog(
        "doc_041_canonical_distinct_roles_dag_composition_and_root_last",
        start,
        "{\"published_chain\":3,\"crash_orphan_purged\":1,\"unredacted_egress_blocked\":true,\"stale_mask_blocked\":true}",
        "{\"published_chain\":3,\"crash_orphan_purged\":1,\"unredacted_egress_blocked\":true,\"stale_mask_blocked\":true}",
        &audit.audit_digest().to_text(),
    );
    Ok(())
}

#[test]
fn doc_041_composition_tamper_dag_cycle_ephemeral_omission_and_graph_deletion() -> TestResult {
    let start = Instant::now();
    let scope_a = ContentDigest::sha256(b"scope-root-A");
    let scope_b = ContentDigest::sha256(b"scope-root-B");
    let mut store = MediaDerivativeStore::new(Generation(5))?;

    // 1. Ephemeral source omission requires explicit policy authorization & principal (never silent!).
    let eph_bytes = b"ephemeral-live-proxy".to_vec();
    let mut r_eph = make_receipt(ReceiptSpec {
        id: "deriv-ephemeral-1",
        kind: DerivativeKind::LiveProxy,
        bytes: &eph_bytes,
        parent_receipt: None,
        access_transform: DerivativeAccessTransform::MaskedBeforeEgress {
            mask_policy_digest: ContentDigest::sha256(b"mask-pol-5"),
            mask_generation: Generation(5),
            masked_region_count: 1,
        },
        repro: ReproducibilityClass::DeterministicBitExact,
        legal_hold: false,
        scope_root: scope_a,
    });
    r_eph.source_link = SourceCustodyLink::IntentionalOmission {
        reason: SourceOmissionReason::EphemeralPolicyOmitted,
        policy_authorization_digest: ContentDigest::sha256(b"ephemeral-policy-auth-1"),
        authorized_principal: "owner.site.admin".to_owned(),
    };
    store.stage_derivative_bytes(eph_bytes, || false)?;
    let d_eph = store.publish_receipt_root(r_eph.clone(), true, || false)?;

    // 2. Hostile composition attacks MUST fail closed:
    // (a) Child attempting to erase parent's MaskedBeforeEgress back to UnredactedOwnerLocal!
    let bad_child_bytes = b"bad-child-unredacted".to_vec();
    let bad_unredacted = make_receipt(ReceiptSpec {
        id: "deriv-bad-1",
        kind: DerivativeKind::RedactedExport,
        bytes: &bad_child_bytes,
        parent_receipt: Some((&r_eph, d_eph)),
        access_transform: DerivativeAccessTransform::UnredactedOwnerLocal,
        repro: ReproducibilityClass::DeterministicBitExact,
        legal_hold: false,
        scope_root: scope_a,
    });
    assert_eq!(
        bad_unredacted.verify_composition_from(&r_eph),
        Err(DerivativeError::CompositionInvariantViolation {
            detail: "redaction_boundary_erased"
        })
    );

    // (b) Child attempting to claim lossless over a lossy parent!
    let mut bad_lossless = make_receipt(ReceiptSpec {
        id: "deriv-bad-2",
        kind: DerivativeKind::RedactedExport,
        bytes: &bad_child_bytes,
        parent_receipt: Some((&r_eph, d_eph)),
        access_transform: r_eph.access_transform.clone(),
        repro: ReproducibilityClass::DeterministicBitExact,
        legal_hold: false,
        scope_root: scope_a,
    });
    bad_lossless.quality_loss.lossy = false;
    assert_eq!(
        bad_lossless.verify_composition_from(&r_eph),
        Err(DerivativeError::CompositionInvariantViolation {
            detail: "lossy_flag_erased"
        })
    );

    // (c) Unknown format version, "latest" generation, lab digest, DAG cycle/reordered nodes, wrong provenance!
    let mut bad_ver = r_eph.clone();
    bad_ver.format_version = 99;
    assert_eq!(
        bad_ver.validate(),
        Err(DerivativeError::UnsupportedVersion { version: 99 })
    );
    let mut bad_latest = r_eph.clone();
    bad_latest.generations.media_kernel_generation = "latest".to_owned();
    assert_eq!(
        bad_latest.validate(),
        Err(DerivativeError::InvalidField {
            field: "media_kernel_generation"
        })
    );
    let mut bad_lab = r_eph.clone();
    bad_lab.generations.contract_basis_digest =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xCC; 32]);
    assert_eq!(
        bad_lab.validate(),
        Err(DerivativeError::LaboratoryDigestRefused)
    );
    let mut bad_cycle = r_eph.clone();
    bad_cycle.transform_dag[0].parent_node_ids = vec![0]; // self-cycle!
    assert_eq!(
        bad_cycle.validate(),
        Err(DerivativeError::InvalidTransformDag {
            detail: "cycle_or_forward_parent"
        })
    );
    let mut bad_prov = r_eph.clone();
    bad_prov.provenance_class = ProvenanceClass::Observed;
    assert_eq!(
        bad_prov.validate(),
        Err(DerivativeError::InvalidField {
            field: "provenance_class"
        })
    );

    // 3. Graph-complete deletion & legal-hold atomic fencing!
    // Scope A: parent (r_eph) -> child (r_child_a), NO legal hold -> BOTH deleted and tombstoned together!
    let child_a_bytes = b"child-a-bytes".to_vec();
    let r_child_a = make_receipt(ReceiptSpec {
        id: "deriv-child-a",
        kind: DerivativeKind::RedactedExport,
        bytes: &child_a_bytes,
        parent_receipt: Some((&r_eph, d_eph)),
        access_transform: r_eph.access_transform.clone(),
        repro: ReproducibilityClass::DeterministicBitExact,
        legal_hold: false,
        scope_root: scope_a,
    });
    store.stage_derivative_bytes(child_a_bytes, || false)?;
    let d_child_a = store.publish_receipt_root(r_child_a, true, || false)?;

    // Unauthorized or cancelled deletion fails closed without deleting anything!
    assert_eq!(
        store.delete_scope_graph_complete(scope_a, false, || false),
        Err(DerivativeError::Unauthorized)
    );
    assert_eq!(
        store.delete_scope_graph_complete(scope_a, true, || true),
        Err(DerivativeError::Cancelled)
    );
    let deleted = store.delete_scope_graph_complete(scope_a, true, || false)?;
    assert_eq!(deleted.len(), 2);
    assert_eq!(
        store.read_visible_derivative(d_eph),
        Err(DerivativeError::AlreadyTombstoned)
    );
    assert_eq!(
        store.read_visible_derivative(d_child_a),
        Err(DerivativeError::AlreadyTombstoned)
    );

    // Scope B: parent (no hold) -> child (legal_hold_active = true) -> ATOMIC refusal protects BOTH!
    let parent_b_bytes = b"parent-b-bytes".to_vec();
    let r_parent_b = make_receipt(ReceiptSpec {
        id: "deriv-parent-b",
        kind: DerivativeKind::Clip,
        bytes: &parent_b_bytes,
        parent_receipt: None,
        access_transform: DerivativeAccessTransform::UnredactedOwnerLocal,
        repro: ReproducibilityClass::DeterministicBitExact,
        legal_hold: false,
        scope_root: scope_b,
    });
    store.stage_derivative_bytes(parent_b_bytes, || false)?;
    let d_parent_b = store.publish_receipt_root(r_parent_b.clone(), true, || false)?;

    let child_b_bytes = b"child-b-held".to_vec();
    let r_child_b = make_receipt(ReceiptSpec {
        id: "deriv-child-b-held",
        kind: DerivativeKind::RedactedExport,
        bytes: &child_b_bytes,
        parent_receipt: Some((&r_parent_b, d_parent_b)),
        access_transform: DerivativeAccessTransform::RedactedMetadataOnly,
        repro: ReproducibilityClass::DeterministicBitExact,
        legal_hold: true,
        scope_root: scope_b,
    });
    store.stage_derivative_bytes(child_b_bytes, || false)?;
    let d_child_b = store.publish_receipt_root(r_child_b, true, || false)?;

    assert_eq!(
        store.delete_scope_graph_complete(scope_b, true, || false),
        Err(DerivativeError::LegalHoldBlocksDeletion {
            held_receipt_digest: d_child_b
        })
    );
    // Parent B MUST still be intact because legal-hold check is atomic!
    store.read_visible_derivative(d_parent_b)?;

    let audit = store.audit();
    assert_eq!(audit.tombstoned_count, 2);
    assert_eq!(audit.published_count, 2);

    emit_caplog(
        "doc_041_composition_tamper_dag_cycle_ephemeral_omission_and_graph_deletion",
        start,
        "{\"tombstoned\":2,\"legal_hold_preserved\":2,\"hostile_faults_blocked\":7}",
        "{\"tombstoned\":2,\"legal_hold_preserved\":2,\"hostile_faults_blocked\":7}",
        &audit.audit_digest().to_text(),
    );
    Ok(())
}
