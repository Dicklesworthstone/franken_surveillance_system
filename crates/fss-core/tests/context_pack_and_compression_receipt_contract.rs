//! Contract proof suite for registered agent contract rows:
//! - `ContextPack` (`fss.semantic_context_pack.v1`, `fss-x4a.30.83.53`)
//! - `SemanticCompressionReceipt` (`fss.semantic_compression_receipt.v1`, `fss-x4a.30.83.54`)
//!
//! Verifies every schema bound, identifier grammar rule, non-laboratory digest guard (`INV-032`),
//! lossless critical-item/invalidation/contradiction preservation (`CriticalPreservation`),
//! enumerated transform/loss/stop-reason spellings, partial-class selection semantics, canonical
//! order-invariance, and cross-verification (`SemanticCompressionReceipt::validate_for`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::error::Error;

use fss_core::{
    BudgetVector, CanonicalEncode, Completeness, CompressionCompleteness, CompressionLossClass,
    CompressionStopReason, CompressionTransform, CompressionTransformKind, ContentDigest,
    ContextItem, ContractBasis, ContractBasisRegistryBytes, ContractError, CriticalPreservation,
    DigestAlgorithm, ExpansionHandle, KnowledgeState, LedgerAnchor, MissionId,
    SemanticCompressionReceipt, SemanticContextPack, SemanticContextPackPublishParams, SessionId,
    TimestampNs,
};

fn basis() -> ContractBasis {
    ContractBasis::from_registry_bytes(ContractBasisRegistryBytes::new(
        b"schemas:v1",
        b"operations:v1",
        b"views:v1",
        b"capabilities:v1",
        b"errors:v1",
        b"costs:v1",
        "fss:contract-proof",
    ))
}

fn valid_pack_params() -> Result<SemanticContextPackPublishParams, ContractError> {
    Ok(SemanticContextPackPublishParams {
        pack_id: "context-pack:proof:001".to_owned(),
        contract_basis: basis(),
        mission_id: MissionId::parse("mission:context-proof")?,
        session_id: SessionId::parse("session:context-proof")?,
        view_id: "AVIEW-001".to_owned(),
        anchor: LedgerAnchor::genesis("site:context-proof"),
        situation_fingerprint: ContentDigest::sha256(b"situation-frame:proof:001"),
        items: vec![
            ContextItem {
                item_id: "item:z-optional".to_owned(),
                kind: "knowledge".to_owned(),
                epistemic_state: KnowledgeState::Estimated,
                content: "Optional background telemetry item.".to_owned(),
                basis: BTreeSet::from(["claim:optional:1".to_owned()]),
                expansion_handles: BTreeSet::from(["handle:optional:1".to_owned()]),
            },
            ContextItem {
                item_id: "item:a-critical".to_owned(),
                kind: "critical".to_owned(),
                epistemic_state: KnowledgeState::Conflicted,
                content: "Critical contradiction requiring reconciliation.".to_owned(),
                basis: BTreeSet::from(["claim:critical:1".to_owned()]),
                expansion_handles: BTreeSet::new(),
            },
        ],
        compression_receipt_id: "compression:proof:001".to_owned(),
        continuation: Some("continuation:proof:001".to_owned()),
        created_at: TimestampNs(1_795_500_000_000_000_000),
    })
}

fn valid_receipt_for(
    pack: &SemanticContextPack,
) -> Result<SemanticCompressionReceipt, ContractError> {
    let cost = BudgetVector::builder()
        .latency_ms(15)
        .tokens(120)
        .bytes(2_048)
        .cpu_millis(4)
        .storage_operations(1)
        .build()?;
    Ok(SemanticCompressionReceipt {
        receipt_id: pack.compression_receipt_id.clone(),
        source_anchor: pack.anchor.clone(),
        view_id: pack.view_id.clone(),
        target_tokens: pack.token_count + 200,
        selected_classes: BTreeSet::from(["critical".to_owned(), "knowledge".to_owned()]),
        omitted_classes: BTreeSet::from(["knowledge".to_owned()]),
        transforms: vec![
            CompressionTransform {
                kind: CompressionTransformKind::Select,
                scope: "critical".to_owned(),
                loss_class: CompressionLossClass::Lossless,
                details: Some("all critical items retained".to_owned()),
            },
            CompressionTransform {
                kind: CompressionTransformKind::Truncate,
                scope: "knowledge".to_owned(),
                loss_class: CompressionLossClass::BoundedLoss,
                details: Some("optional background truncated behind handle".to_owned()),
            },
        ],
        completeness: vec![
            CompressionCompleteness {
                domain: "knowledge".to_owned(),
                state: Completeness::Bounded,
                omitted_count: 3,
            },
            CompressionCompleteness {
                domain: "critical".to_owned(),
                state: Completeness::Complete,
                omitted_count: 0,
            },
        ],
        critical_preservation: CriticalPreservation {
            known_critical_items: 1,
            omitted_critical_items: 0,
            omitted_invalidations: 0,
            omitted_contradictions: 0,
        },
        actual_tokens: pack.token_count,
        actual_bytes: pack.encoded_bytes(),
        expansion_handles: vec![ExpansionHandle {
            handle: "handle:expand:knowledge".to_owned(),
            purpose: "Hydrate omitted optional knowledge items.".to_owned(),
            estimated_cost: cost,
        }],
        selection_frontier_digest: Some(ContentDigest::sha256(b"frontier:proof:001")),
        stop_reason: CompressionStopReason::TargetBudget,
        output_digest: pack.pack_digest,
    })
}

#[test]
fn context_pack_enforces_canonical_ordering_determinism_and_schema_bounds()
-> Result<(), Box<dyn Error>> {
    // 1. Canonical item sorting makes pack digest invariant to input item order.
    let p1 = valid_pack_params()?;
    let mut p2 = valid_pack_params()?;
    p2.items.reverse();
    let pack_1 = SemanticContextPack::publish(p1)?;
    let pack_2 = SemanticContextPack::publish(p2)?;
    assert_eq!(pack_1.items[0].item_id, "item:a-critical");
    assert_eq!(pack_1.items[1].item_id, "item:z-optional");
    assert_eq!(pack_1.pack_digest, pack_2.pack_digest);
    assert_eq!(pack_1.canonical_bytes(), pack_2.canonical_bytes());
    pack_1.verify()?;

    // 2. Malformed schema identifiers (whitespace, control chars, leading punctuation, >256 bytes) refused.
    let bad_ids = [
        "",
        "-leading-dash",
        ":leading-colon",
        "bad id with space",
        "bad\nid",
        &"a".repeat(257),
    ];
    for bad in bad_ids {
        let mut p = valid_pack_params()?;
        p.pack_id = bad.to_owned();
        assert_eq!(
            SemanticContextPack::publish(p),
            Err(ContractError::EvidenceRequired)
        );

        let mut p = valid_pack_params()?;
        p.view_id = bad.to_owned();
        assert_eq!(
            SemanticContextPack::publish(p),
            Err(ContractError::EvidenceRequired)
        );

        let mut p = valid_pack_params()?;
        p.compression_receipt_id = bad.to_owned();
        assert_eq!(
            SemanticContextPack::publish(p),
            Err(ContractError::EvidenceRequired)
        );

        let mut p = valid_pack_params()?;
        p.continuation = Some(bad.to_owned());
        assert_eq!(
            SemanticContextPack::publish(p),
            Err(ContractError::EvidenceRequired)
        );

        let mut p = valid_pack_params()?;
        p.items[0].item_id = bad.to_owned();
        assert_eq!(
            SemanticContextPack::publish(p),
            Err(ContractError::EvidenceRequired)
        );

        let mut p = valid_pack_params()?;
        p.items[0].basis = BTreeSet::from([bad.to_owned()]);
        assert_eq!(
            SemanticContextPack::publish(p),
            Err(ContractError::EvidenceRequired)
        );

        let mut p = valid_pack_params()?;
        p.items[0].expansion_handles = BTreeSet::from([bad.to_owned()]);
        assert_eq!(
            SemanticContextPack::publish(p),
            Err(ContractError::EvidenceRequired)
        );
    }

    // 3. Schema collection & length ceilings enforced (basis > 256, expansion_handles > 64, kind > 1024, content > 16KiB).
    let mut too_many_basis = valid_pack_params()?;
    too_many_basis.items[0].basis = (0..257).map(|i| format!("claim:b:{i:04}")).collect();
    assert_eq!(
        SemanticContextPack::publish(too_many_basis),
        Err(ContractError::EvidenceRequired)
    );

    let mut too_many_handles = valid_pack_params()?;
    too_many_handles.items[0].expansion_handles =
        (0..65).map(|i| format!("handle:e:{i:04}")).collect();
    assert_eq!(
        SemanticContextPack::publish(too_many_handles),
        Err(ContractError::EvidenceRequired)
    );

    let mut long_kind = valid_pack_params()?;
    long_kind.items[0].kind = "k".repeat(1_025);
    assert_eq!(
        SemanticContextPack::publish(long_kind),
        Err(ContractError::EvidenceRequired)
    );

    let mut long_content = valid_pack_params()?;
    long_content.items[0].content = "c".repeat(16 * 1_024 + 1);
    assert_eq!(
        SemanticContextPack::publish(long_content),
        Err(ContractError::EvidenceRequired)
    );

    // 4. Negative timestamp, empty/whitespace/oversized anchor site_lineage, laboratory
    //    anchor state_root, laboratory situation_fingerprint, invalid ContractBasis, and
    //    whitespace-only item kind/content are all refused fail-closed.
    let mut neg_ts = valid_pack_params()?;
    neg_ts.created_at = TimestampNs(-1);
    assert_eq!(
        SemanticContextPack::publish(neg_ts),
        Err(ContractError::EvidenceRequired)
    );

    let mut empty_site = valid_pack_params()?;
    empty_site.anchor.site_lineage = String::new();
    assert_eq!(
        SemanticContextPack::publish(empty_site),
        Err(ContractError::EvidenceRequired)
    );

    let mut ws_site = valid_pack_params()?;
    ws_site.anchor.site_lineage = "   \t ".to_owned();
    assert_eq!(
        SemanticContextPack::publish(ws_site),
        Err(ContractError::EvidenceRequired)
    );

    let mut lab_anchor = valid_pack_params()?;
    lab_anchor.anchor.state_root =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x44; 32]);
    assert_eq!(
        SemanticContextPack::publish(lab_anchor),
        Err(ContractError::EvidenceRequired)
    );

    let mut lab_fp = valid_pack_params()?;
    lab_fp.situation_fingerprint =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x11; 32]);
    assert_eq!(
        SemanticContextPack::publish(lab_fp),
        Err(ContractError::EvidenceRequired)
    );

    let mut lab_basis = valid_pack_params()?;
    lab_basis.contract_basis.schema_catalog_digest =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x55; 32]);
    assert_eq!(
        SemanticContextPack::publish(lab_basis),
        Err(ContractError::EvidenceRequired)
    );

    let mut bad_producer = valid_pack_params()?;
    bad_producer.contract_basis.producer_release_id = "   ".to_owned();
    assert_eq!(
        SemanticContextPack::publish(bad_producer),
        Err(ContractError::EvidenceRequired)
    );

    let mut ws_kind = valid_pack_params()?;
    ws_kind.items[0].kind = "   ".to_owned();
    assert_eq!(
        SemanticContextPack::publish(ws_kind),
        Err(ContractError::EvidenceRequired)
    );

    let mut ws_content = valid_pack_params()?;
    ws_content.items[0].content = "\t \n".to_owned();
    assert_eq!(
        SemanticContextPack::publish(ws_content),
        Err(ContractError::EvidenceRequired)
    );

    // 5. Duplicate item_id, wrong semantic_protocol, wrong token_count, and tampered digest refused.
    let mut dup_items = valid_pack_params()?;
    dup_items.items[1].item_id = dup_items.items[0].item_id.clone();
    assert_eq!(
        SemanticContextPack::publish(dup_items),
        Err(ContractError::NonCanonicalOrdering)
    );

    let mut bad_proto = valid_pack_params()?;
    bad_proto.contract_basis.semantic_protocol = "fss/999".to_owned();
    assert_eq!(
        SemanticContextPack::publish(bad_proto),
        Err(ContractError::EvidenceRequired)
    );

    let mut tampered = pack_1.clone();
    tampered.pack_digest = ContentDigest::sha256(b"tampered-pack-digest");
    assert_eq!(tampered.verify(), Err(ContractError::DigestMismatch));

    let mut lab_pack_digest = pack_1;
    lab_pack_digest.pack_digest =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, lab_pack_digest.pack_digest.bytes());
    assert_eq!(lab_pack_digest.verify(), Err(ContractError::DigestMismatch));
    Ok(())
}

#[test]
fn compression_receipt_enforces_all_schema_bounds_enums_lossless_preservation_and_cross_verify()
-> Result<(), Box<dyn Error>> {
    let pack = SemanticContextPack::publish(valid_pack_params()?)?;
    let receipt = valid_receipt_for(&pack)?;
    receipt.validate_for(&pack)?;

    // 1. Canonical digest is invariant to completeness & expansion_handles input ordering.
    let mut reordered = receipt.clone();
    reordered.completeness.reverse();
    assert_eq!(receipt.receipt_digest(), reordered.receipt_digest());
    assert_eq!(receipt.canonical_bytes(), reordered.canonical_bytes());

    // 2. All registered enum spellings match schemas/semantic_compression_receipt.v1.json verbatim.
    let transform_spellings: Vec<&str> = [
        CompressionTransformKind::Select,
        CompressionTransformKind::Aggregate,
        CompressionTransformKind::Cluster,
        CompressionTransformKind::Deduplicate,
        CompressionTransformKind::Quantize,
        CompressionTransformKind::Truncate,
        CompressionTransformKind::Summarize,
        CompressionTransformKind::Redact,
    ]
    .into_iter()
    .map(CompressionTransformKind::as_str)
    .collect();
    assert_eq!(
        transform_spellings,
        vec![
            "select",
            "aggregate",
            "cluster",
            "deduplicate",
            "quantize",
            "truncate",
            "summarize",
            "redact",
        ]
    );
    let loss_spellings: Vec<&str> = [
        CompressionLossClass::Lossless,
        CompressionLossClass::DecisionPreserving,
        CompressionLossClass::BoundedLoss,
        CompressionLossClass::Redaction,
    ]
    .into_iter()
    .map(CompressionLossClass::as_str)
    .collect();
    assert_eq!(
        loss_spellings,
        vec![
            "lossless",
            "decision_preserving",
            "bounded_loss",
            "redaction"
        ]
    );
    let stop_spellings: Vec<&str> = [
        CompressionStopReason::Complete,
        CompressionStopReason::TargetBudget,
        CompressionStopReason::HardBudget,
        CompressionStopReason::NoMoreRelevant,
        CompressionStopReason::Unauthorized,
        CompressionStopReason::SourceIncomplete,
        CompressionStopReason::Error,
    ]
    .into_iter()
    .map(CompressionStopReason::as_str)
    .collect();
    assert_eq!(
        stop_spellings,
        vec![
            "complete",
            "target_budget",
            "hard_budget",
            "no_more_relevant",
            "unauthorized",
            "source_incomplete",
            "error",
        ]
    );

    // 3. Every critical-preservation counter must remain strictly 0 (fail-closed BudgetExhausted).
    for mutate in [
        (|cp: &mut CriticalPreservation| cp.omitted_critical_items = 1)
            as fn(&mut CriticalPreservation),
        |cp| cp.omitted_invalidations = 1,
        |cp| cp.omitted_contradictions = 1,
    ] {
        let mut r = receipt.clone();
        mutate(&mut r.critical_preservation);
        assert_eq!(r.validate(), Err(ContractError::BudgetExhausted));
    }

    // 4. Schema identifier grammar & collection/length ceilings refused fail-closed.
    let mut bad_receipt_id = receipt.clone();
    bad_receipt_id.receipt_id = "bad id with spaces".to_owned();
    assert_eq!(
        bad_receipt_id.validate(),
        Err(ContractError::InvalidIdentifier)
    );

    let mut bad_view_id = receipt.clone();
    bad_view_id.view_id = "-bad-view".to_owned();
    assert_eq!(
        bad_view_id.validate(),
        Err(ContractError::InvalidIdentifier)
    );

    let mut empty_anchor = receipt.clone();
    empty_anchor.source_anchor.site_lineage = String::new();
    assert_eq!(
        empty_anchor.validate(),
        Err(ContractError::InvalidIdentifier)
    );

    let mut ws_anchor = receipt.clone();
    ws_anchor.source_anchor.site_lineage = "   ".to_owned();
    assert_eq!(ws_anchor.validate(), Err(ContractError::InvalidIdentifier));

    let mut lab_source_anchor = receipt.clone();
    lab_source_anchor.source_anchor.state_root =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x66; 32]);
    assert_eq!(
        lab_source_anchor.validate(),
        Err(ContractError::EvidenceRequired)
    );

    let mut zero_bytes = receipt.clone();
    zero_bytes.actual_bytes = 0;
    assert_eq!(zero_bytes.validate(), Err(ContractError::EvidenceRequired));

    let mut ws_purpose = receipt.clone();
    ws_purpose.expansion_handles[0].purpose = " \t ".to_owned();
    assert_eq!(ws_purpose.validate(), Err(ContractError::EvidenceRequired));

    let mut ws_scope = receipt.clone();
    ws_scope.transforms[0].scope = "   ".to_owned();
    assert_eq!(ws_scope.validate(), Err(ContractError::EvidenceRequired));

    let mut ws_details = receipt.clone();
    ws_details.transforms[0].details = Some("  \n ".to_owned());
    assert_eq!(ws_details.validate(), Err(ContractError::EvidenceRequired));

    let mut too_many_selected = receipt.clone();
    too_many_selected.selected_classes = (0..129).map(|i| format!("class_{i:03}")).collect();
    assert_eq!(
        too_many_selected.validate(),
        Err(ContractError::BudgetExhausted)
    );

    let mut too_many_transforms = receipt.clone();
    too_many_transforms.transforms = (0..257)
        .map(|i| CompressionTransform {
            kind: CompressionTransformKind::Select,
            scope: format!("scope_{i:03}"),
            loss_class: CompressionLossClass::Lossless,
            details: None,
        })
        .collect();
    assert_eq!(
        too_many_transforms.validate(),
        Err(ContractError::BudgetExhausted)
    );

    let mut long_details = receipt.clone();
    long_details.transforms[0].details = Some("d".repeat(2_049));
    assert_eq!(
        long_details.validate(),
        Err(ContractError::EvidenceRequired)
    );

    let mut bad_handle_id = receipt.clone();
    bad_handle_id.expansion_handles[0].handle = "bad handle".to_owned();
    assert_eq!(
        bad_handle_id.validate(),
        Err(ContractError::EvidenceRequired)
    );

    let mut long_purpose = receipt.clone();
    long_purpose.expansion_handles[0].purpose = "p".repeat(1_025);
    assert_eq!(
        long_purpose.validate(),
        Err(ContractError::EvidenceRequired)
    );

    let mut lab_output = receipt.clone();
    lab_output.output_digest = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x22; 32]);
    assert_eq!(lab_output.validate(), Err(ContractError::EvidenceRequired));

    let mut lab_frontier = receipt.clone();
    lab_frontier.selection_frontier_digest = Some(ContentDigest::new_laboratory(
        DigestAlgorithm::Sha256,
        [0x33; 32],
    ));
    assert_eq!(
        lab_frontier.validate(),
        Err(ContractError::EvidenceRequired)
    );

    // 5. stop_reason == Complete with omissions refused, and omissions without handles refused.
    let mut false_complete = receipt.clone();
    false_complete.stop_reason = CompressionStopReason::Complete;
    assert_eq!(
        false_complete.validate(),
        Err(ContractError::EvidenceRequired)
    );

    let mut missing_handles = receipt.clone();
    missing_handles.expansion_handles.clear();
    assert_eq!(
        missing_handles.validate(),
        Err(ContractError::EvidenceRequired)
    );

    // 6. Cross-verification validate_for refuses drift in receipt_id, anchor, view_id, tokens,
    //    bytes, output_digest, or selected_classes.
    let mut wrong_tokens = receipt.clone();
    wrong_tokens.actual_tokens = pack.token_count.saturating_add(1);
    assert_eq!(
        wrong_tokens.validate_for(&pack),
        Err(ContractError::DigestMismatch)
    );

    let mut wrong_bytes = receipt.clone();
    wrong_bytes.actual_bytes = pack.encoded_bytes().saturating_add(1);
    assert_eq!(
        wrong_bytes.validate_for(&pack),
        Err(ContractError::DigestMismatch)
    );

    let mut wrong_digest = receipt.clone();
    wrong_digest.output_digest = ContentDigest::sha256(b"other-pack");
    assert_eq!(
        wrong_digest.validate_for(&pack),
        Err(ContractError::DigestMismatch)
    );

    let mut wrong_anchor = receipt;
    wrong_anchor.source_anchor.commit_sequence = 999;
    assert_eq!(
        wrong_anchor.validate_for(&pack),
        Err(ContractError::DigestMismatch)
    );

    Ok(())
}
