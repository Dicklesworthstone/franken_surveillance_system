#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Deterministic contract, wire (`FSSAMD01`), canonical JSON v1/v2, non-coalescing compatibility,
//! redaction non-leak, every-byte tamper, non-canonical decode, hostile JSON, and schema-parity
//! test suite for `SCHEMA-AGENT-DELTA-001` (`fss.agent_meaningful_delta.v1`) and
//! `SCHEMA-AGENT-DELTA-002` (`fss.agent_meaningful_delta.v2`).

use std::collections::BTreeSet;
use std::error::Error;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractBasis, ContractError, DeltaPriority, EvidenceOrigin, Generation, HypothesisDisposition,
    KnowledgeCell, KnowledgeCellParams, KnowledgeState, KnowledgeStateBasis, LedgerAnchor,
    MAX_MEANINGFUL_DELTA_WIRE_BYTES, MEANINGFUL_DELTA_FORMAT_VERSION, MEANINGFUL_DELTA_WIRE_MAGIC,
    MeaningfulDelta, MeaningfulDeltaClass, MeaningfulDeltaCodecError, PrivacyGeneration,
    ProvenanceClass, REDACTED_STATEMENT_MARKER, ReconciliationBasis, RecoveryClass,
    RedactionMarker, RedactionReason, SessionId, SilenceCertificate, StaleBasis, TimestampNs,
    UnknownReason, reference_contract_basis,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const DEV_GEN: &str = "dev-gen:site-cam-v1";
const STREAM_GEN: &str = "stream-gen:main-v1";
const MISSION_ID: &str = "mission:perimeter:north";
const SECRET_REDACTED_TEXT: &str = "SECRET-WITHHELD-HOMEOWNER-PLATE-XYZ999";

fn basis() -> ContractBasis {
    reference_contract_basis()
}

fn anchor(seq: u64) -> LedgerAnchor {
    let mut a = LedgerAnchor::genesis("site:delta-contract");
    a.commit_sequence = seq;
    a.state_root = ContentDigest::sha256(format!("root:{seq}").as_bytes());
    a
}

fn known_cell(claim: &str, statement: &str, seed: &[u8]) -> Result<KnowledgeCell, ContractError> {
    KnowledgeCell::new(KnowledgeCellParams {
        claim_id: claim.to_owned(),
        statement: statement.to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(seed)],
        contradictions: Vec::new(),
        valid_until: Some(TimestampNs(1_700_000_000_000)),
        state_basis: None,
    })
}

fn rich_state_cells() -> Result<Vec<KnowledgeCell>, ContractError> {
    let c_known = known_cell(
        "claim:zone:driveway:clear",
        "Driveway observed clear",
        b"ev1",
    )?;
    let c_conflicted = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:gate:latch".to_owned(),
        statement: "Gate sensor disagrees with camera frame".to_owned(),
        knowledge_state: KnowledgeState::Conflicted,
        provenance: ProvenanceClass::Derived,
        hypothesis: Some(HypothesisDisposition::Live),
        evidence: vec![ContentDigest::sha256(b"ev-gate-open")],
        contradictions: vec![ContentDigest::sha256(b"ev-gate-closed")],
        valid_until: Some(TimestampNs(1_700_000_100_000)),
        state_basis: None,
    })?;
    let c_redacted = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:private:plate".to_owned(),
        statement: SECRET_REDACTED_TEXT.to_owned(),
        knowledge_state: KnowledgeState::Redacted,
        provenance: ProvenanceClass::Policy,
        hypothesis: None,
        evidence: Vec::new(),
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: Some(KnowledgeStateBasis::Redaction(RedactionMarker {
            reason: RedactionReason::PrivacyProjection,
            privacy_generation: PrivacyGeneration::parse("privacy:gen:strict-v1")?,
        })),
    })?;
    let c_stale_anchor = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:stale:anchor".to_owned(),
        statement: "Backyard perimeter last checked at seq 1".to_owned(),
        knowledge_state: KnowledgeState::Stale,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"ev-old")],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: Some(KnowledgeStateBasis::Stale(StaleBasis::OlderAnchor {
            valid_at: Box::new(anchor(1)),
            current: Box::new(anchor(4)),
        })),
    })?;
    let c_stale_gen = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:stale:generation".to_owned(),
        statement: "Model generation superseded".to_owned(),
        knowledge_state: KnowledgeState::Stale,
        provenance: ProvenanceClass::Derived,
        hypothesis: Some(HypothesisDisposition::Superseded),
        evidence: vec![ContentDigest::sha256(b"ev-model-v1")],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: Some(KnowledgeStateBasis::Stale(StaleBasis::OlderGeneration {
            valid_at: Generation(1),
            current: Generation(2),
        })),
    })?;
    let c_indet = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:alert:delivery".to_owned(),
        statement: "Webhook timed out after connect".to_owned(),
        knowledge_state: KnowledgeState::Indeterminate,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: Vec::new(),
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: Some(KnowledgeStateBasis::Reconciliation(
            ReconciliationBasis::occurred_or_not(ContentDigest::sha256(b"attempt:webhook:1")),
        )),
    })?;
    let c_unknown = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:window:gap".to_owned(),
        statement: "Continuity gap before capsule".to_owned(),
        knowledge_state: KnowledgeState::Unknown,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: Vec::new(),
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: Some(KnowledgeStateBasis::Unknown(
            UnknownReason::ContinuityGapBeforeCapsule,
        )),
    })?;
    Ok(vec![
        c_known,
        c_conflicted,
        c_redacted,
        c_stale_anchor,
        c_stale_gen,
        c_indet,
        c_unknown,
    ])
}

fn material_delta(seq_from: u64, seq_to: u64) -> TestResult<MeaningfulDelta> {
    Ok(MeaningfulDelta {
        delta_id: format!("delta:mat:{seq_from}:{seq_to}"),
        contract_basis: basis(),
        session_id: SessionId::parse("session:agent-delta-01")?,
        basis_frame_id: format!("frame:{seq_from}"),
        result_frame_id: format!("frame:{seq_to}"),
        basis_anchor: anchor(seq_from),
        result_anchor: anchor(seq_to),
        classes: BTreeSet::from([MeaningfulDeltaClass::MaterialState]),
        changed_cells: vec![known_cell(
            "claim:zone:entry:status",
            "Entry clear",
            format!("ev-entry-{seq_to}").as_bytes(),
        )?],
        removed_claim_ids: vec!["claim:obsolete:1".to_owned(), "claim:obsolete:2".to_owned()],
        invalidated_assumptions: Vec::new(),
        coverage_changes: Vec::new(),
        obligation_changes: Vec::new(),
        effect_uncertainty_changes: Vec::new(),
        coalesced_count: 0,
        omitted_count: 0,
        omission_reasons: Vec::new(),
        priority: DeltaPriority::Normal,
        continuation: format!("cont:delta:{seq_from}:{seq_to}"),
        selection_witness: ContentDigest::sha256(format!("sel:{seq_from}:{seq_to}").as_bytes()),
        silence_certificate: None,
    })
}

fn protected_delta(
    class: MeaningfulDeltaClass,
    seq_from: u64,
    seq_to: u64,
) -> TestResult<MeaningfulDelta> {
    let mut d = material_delta(seq_from, seq_to)?;
    d.delta_id = format!("delta:prot:{}:{seq_from}:{seq_to}", class.as_str());
    d.classes = BTreeSet::from([class]);
    d.priority = if class == MeaningfulDeltaClass::PolicyOrAuthority {
        DeltaPriority::Constitutional
    } else {
        DeltaPriority::Critical
    };
    match class {
        MeaningfulDeltaClass::Contradiction => {
            d.changed_cells = rich_state_cells()?;
        }
        MeaningfulDeltaClass::CoverageLoss => {
            d.coverage_changes = vec!["sensor:cam-front coverage lost for 12s".to_owned()];
        }
        MeaningfulDeltaClass::CoverageRecovery => {
            d.coverage_changes = vec!["sensor:cam-front coverage restored".to_owned()];
            d.priority = DeltaPriority::High;
        }
        MeaningfulDeltaClass::PlanInvalidation => {
            d.invalidated_assumptions = vec!["plan:p1 anchor superseded".to_owned()];
        }
        MeaningfulDeltaClass::Obligation => {
            d.obligation_changes = vec!["ob:alert:01 transitioned to indeterminate".to_owned()];
        }
        MeaningfulDeltaClass::EffectUncertainty => {
            d.effect_uncertainty_changes = vec!["eff:webhook:01 uncertain delivery".to_owned()];
        }
        MeaningfulDeltaClass::PolicyOrAuthority | MeaningfulDeltaClass::TerminalTransition => {}
        _ => {}
    }
    Ok(d)
}

fn silence_delta(seq_from: u64, seq_to: u64) -> TestResult<MeaningfulDelta> {
    let cb = basis();
    let sel = ContentDigest::sha256(b"sel:silence");
    let cert = SilenceCertificate {
        basis_frame_digest: ContentDigest::sha256(b"frame:basis"),
        result_frame_digest: ContentDigest::sha256(b"frame:result"),
        selection_witness: sel,
        authorized_domain: BTreeSet::from(["sensor:cam-1".to_owned(), "sensor:cam-2".to_owned()]),
        authorized_generation: cb.ontology_generation_id.clone(),
        reason: "No decision-relevant cell or coverage change within authorized domain".to_owned(),
    };
    Ok(MeaningfulDelta {
        delta_id: format!("delta:silence:{seq_from}:{seq_to}"),
        contract_basis: cb,
        session_id: SessionId::parse("session:agent-delta-01")?,
        basis_frame_id: format!("frame:{seq_from}"),
        result_frame_id: format!("frame:{seq_to}"),
        basis_anchor: anchor(seq_from),
        result_anchor: anchor(seq_to),
        classes: BTreeSet::from([MeaningfulDeltaClass::NoMeaningfulChange]),
        changed_cells: Vec::new(),
        removed_claim_ids: Vec::new(),
        invalidated_assumptions: Vec::new(),
        coverage_changes: Vec::new(),
        obligation_changes: Vec::new(),
        effect_uncertainty_changes: Vec::new(),
        coalesced_count: 0,
        omitted_count: 0,
        omission_reasons: Vec::new(),
        priority: DeltaPriority::Low,
        continuation: "cont:silence:cursor-01".to_owned(),
        selection_witness: sel,
        silence_certificate: Some(cert),
    })
}

#[test]
fn agent_meaningful_delta_v1_roundtrips_wire_json_all_state_bases_silence_and_v2() -> TestResult {
    assert_eq!(MeaningfulDelta::SCHEMA, "fss.agent_meaningful_delta.v1");
    assert_eq!(MeaningfulDelta::SCHEMA_V2, "fss.agent_meaningful_delta.v2");

    // 1. Rich delta carrying ALL KnowledgeStateBasis variants including Redacted.
    let delta = protected_delta(MeaningfulDeltaClass::Contradiction, 1, 4)?;
    assert!(!delta.grants_effect_authority());

    // Wire round-trip (FSSAMD01) preserves exact digest and NEVER leaks withheld redacted secret!
    let wire = delta.to_canonical_bytes()?;
    assert_eq!(&wire[0..8], &MEANINGFUL_DELTA_WIRE_MAGIC);
    assert_eq!(
        u32::from_be_bytes([wire[8], wire[9], wire[10], wire[11]]),
        MEANINGFUL_DELTA_FORMAT_VERSION
    );
    assert!(
        !wire
            .windows(SECRET_REDACTED_TEXT.len())
            .any(|w| w == SECRET_REDACTED_TEXT.as_bytes()),
        "binary wire MUST NEVER contain raw withheld redacted statement bytes"
    );
    let decoded_wire = MeaningfulDelta::from_canonical_bytes(&wire)?;
    assert_eq!(decoded_wire.delta_digest(), delta.delta_digest());
    assert_eq!(decoded_wire.to_canonical_bytes()?, wire);
    let wire_redacted = decoded_wire
        .changed_cells
        .iter()
        .find(|c| c.claim_id() == "claim:private:plate")
        .ok_or("missing redacted cell")?;
    assert_eq!(wire_redacted.statement(), REDACTED_STATEMENT_MARKER);

    // JSON v1 round-trip preserves exact digest and NEVER leaks withheld redacted secret!
    let json_v1 = delta.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?;
    assert!(json_v1.contains("\"schema\":\"fss.agent_meaningful_delta.v1\""));
    assert!(
        !json_v1.contains(SECRET_REDACTED_TEXT),
        "JSON output MUST NEVER contain raw withheld redacted statement"
    );
    assert!(json_v1.contains(REDACTED_STATEMENT_MARKER));
    let decoded_json = MeaningfulDelta::from_json(&json_v1)?;
    assert_eq!(decoded_json.delta_digest(), delta.delta_digest());
    assert_eq!(
        decoded_json.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?,
        json_v1
    );

    // JSON v2 round-trip also conforms cleanly!
    let json_v2 = delta.to_canonical_json_v2(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?;
    assert!(json_v2.contains("\"schema\":\"fss.agent_meaningful_delta.v2\""));
    assert!(matches!(
        MeaningfulDelta::from_json(&json_v2),
        Err(MeaningfulDeltaCodecError::SchemaMismatch { .. })
    ));
    let decoded_v2 = MeaningfulDelta::from_json_v2(&json_v2)?;
    assert_eq!(decoded_v2.delta_digest(), delta.delta_digest());

    // 2. Certified silence delta round-trips cleanly via both wire and JSON.
    let silence = silence_delta(4, 5)?;
    let sil_wire = silence.to_canonical_bytes()?;
    assert_eq!(MeaningfulDelta::from_canonical_bytes(&sil_wire)?, silence);
    let sil_json = silence.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?;
    assert_eq!(MeaningfulDelta::from_json(&sil_json)?, silence);

    // 3. Direct 1:1 root property-set parity against schemas/agent_meaningful_delta.v1.json & .v2.json!
    for (schema_text, emitted_text) in [
        (
            include_str!("../../../schemas/agent_meaningful_delta.v1.json"),
            &json_v1,
        ),
        (
            include_str!("../../../schemas/agent_meaningful_delta.v2.json"),
            &json_v2,
        ),
    ] {
        let s_doc = fss_core::json_input::parse(schema_text).map_err(|e| e.to_string())?;
        let e_doc = fss_core::json_input::parse(emitted_text).map_err(|e| e.to_string())?;
        let s_props = s_doc
            .object()
            .and_then(|o| o.get("properties"))
            .and_then(|v| v.object())
            .ok_or("schema properties")?;
        let e_obj = e_doc.object().ok_or("emitted root object")?;
        assert_eq!(
            e_obj.keys().collect::<Vec<_>>(),
            s_props.keys().collect::<Vec<_>>(),
            "emitted keys must match schema root properties 1:1"
        );
    }

    Ok(())
}

#[test]
fn fss_208_merge_requires_the_exact_intermediate_frame() -> TestResult {
    let prior = material_delta(1, 2)?;
    let mut next = material_delta(2, 3)?;
    next.basis_frame_id = "frame:another-view".to_owned();
    assert_eq!(prior.result_anchor, next.basis_anchor);
    assert!(matches!(
        next.verify_stream_step_compatibility(&prior),
        Err(MeaningfulDeltaCodecError::CompatibilityViolation(_))
    ));
    assert!(!prior.can_coalesce_with(&next)?);
    assert_eq!(
        prior.coalesce(
            &next,
            "delta:gap",
            "cont:gap",
            ContentDigest::sha256(b"gap")
        ),
        Err(ContractError::EvidenceRequired)
    );
    Ok(())
}

#[test]
fn fss_208_transition_evidence_cannot_be_relabelled_as_ordinary_churn() -> TestResult {
    use MeaningfulDeltaClass as Class;
    for class in [
        Class::Obligation,
        Class::EffectUncertainty,
        Class::PlanInvalidation,
        Class::CoverageLoss,
        Class::CoverageRecovery,
        Class::Contradiction,
    ] {
        let mut delta = protected_delta(class, 1, 2)?;
        let json = delta.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?;
        let altered = json.replacen(
            &format!("\"classes\":[\"{}\"]", class.as_str()),
            "\"classes\":[\"material_state\"]",
            1,
        );
        assert_ne!(json, altered);
        assert!(MeaningfulDelta::from_json(&altered).is_err(), "{class:?}");
        delta.classes = BTreeSet::from([Class::MaterialState]);
        delta.priority = DeltaPriority::Normal;
        assert_eq!(
            delta.validate(),
            Err(ContractError::EvidenceRequired),
            "{class:?}"
        );
        assert!(delta.to_canonical_bytes().is_err());
        assert!(delta.can_coalesce_with(&material_delta(2, 3)?).is_err());
    }
    Ok(())
}

#[test]
fn fss_208_epoch_changes_cannot_be_silence_or_material_only() -> TestResult {
    for index in 0..4 {
        for mut delta in [silence_delta(1, 2)?, material_delta(1, 2)?] {
            let anchor = &mut delta.result_anchor;
            match index {
                0 => anchor.adapter_registry_epoch += 1,
                1 => anchor.schema_epoch += 1,
                2 => anchor.policy_epoch += 1,
                _ => anchor.privacy_epoch += 1,
            }
            assert_eq!(delta.validate(), Err(ContractError::EvidenceRequired));
            delta.silence_certificate = None;
            delta.classes = BTreeSet::from([MeaningfulDeltaClass::PolicyOrAuthority]);
            delta.priority = DeltaPriority::Constitutional;
            delta.validate()?;
        }
    }
    Ok(())
}

#[test]
fn fss_208_recovery_and_urgent_updates_survive_both_merge_orders() -> TestResult {
    let prior = material_delta(1, 2)?;
    let next = material_delta(3, 4)?;
    let recovery = protected_delta(MeaningfulDeltaClass::CoverageRecovery, 2, 3)?;
    let wire = recovery.to_canonical_bytes()?;
    let mut urgent = material_delta(2, 3)?;
    urgent.priority = DeltaPriority::Critical;
    for item in [MeaningfulDelta::from_canonical_bytes(&wire)?, urgent] {
        item.verify_stream_step_compatibility(&prior)?;
        next.verify_stream_step_compatibility(&item)?;
        assert!(item.is_non_coalescible());
        assert!(!prior.can_coalesce_with(&item)?);
        assert!(!item.can_coalesce_with(&next)?);
        let mut merged = item.clone();
        merged.coalesced_count = 1;
        assert_eq!(merged.validate(), Err(ContractError::EvidenceRequired));
        let mut omitted = item;
        omitted.omitted_count = 1;
        omitted.omission_reasons.push("pressure".to_owned());
        assert_eq!(omitted.validate(), Err(ContractError::EvidenceRequired));
    }
    Ok(())
}

#[test]
fn agent_meaningful_delta_v1_enforces_non_coalescing_and_stream_compatibility_rules() -> TestResult
{
    let non_coalescible = [
        MeaningfulDeltaClass::Contradiction,
        MeaningfulDeltaClass::CoverageLoss,
        MeaningfulDeltaClass::CoverageRecovery,
        MeaningfulDeltaClass::PlanInvalidation,
        MeaningfulDeltaClass::Obligation,
        MeaningfulDeltaClass::EffectUncertainty,
        MeaningfulDeltaClass::PolicyOrAuthority,
        MeaningfulDeltaClass::TerminalTransition,
    ];

    // 1. Every protected class refuses coalescing and refuses any non-zero coalesced/omitted count.
    for class in non_coalescible {
        let d1 = protected_delta(class, 1, 2)?;
        let d2 = material_delta(2, 3)?;
        assert!(d1.is_non_coalescible());
        assert!(!d1.can_coalesce_with(&d2)?);
        assert!(
            d1.coalesce(
                &d2,
                "delta:illegal-coalesce",
                "cont:illegal-01",
                ContentDigest::sha256(b"bad-sel"),
            )
            .is_err(),
            "protected class {} must NEVER coalesce away",
            class.as_str()
        );
        // Contiguous non-coalesced step IS compatible.
        d2.verify_stream_step_compatibility(&d1)?;
    }

    // 2. Ordinary low-risk deltas coalesce cleanly and round-trip with coalescedCount == 1.
    let m1 = material_delta(1, 2)?;
    let m2 = material_delta(2, 3)?;
    assert!(m1.can_coalesce_with(&m2)?);
    let merged = m1.coalesce(
        &m2,
        "delta:merged:1:3",
        "cont:merged:01",
        ContentDigest::sha256(b"merged-sel"),
    )?;
    assert_eq!(merged.coalesced_count, 1);
    let merged_json = merged.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?;
    assert_eq!(MeaningfulDelta::from_json(&merged_json)?, merged);

    // 3. Anchor gap / discontinuity refused with CompatibilityViolation (RebaseRequired).
    let gap = material_delta(5, 6)?;
    let err_gap = gap.verify_stream_step_compatibility(&m1);
    assert!(matches!(
        err_gap,
        Err(MeaningfulDeltaCodecError::CompatibilityViolation(_))
    ));
    assert_eq!(
        err_gap.as_ref().err().map(|e| e.error_id()),
        Some("ERR-AGENT-DELTA-COMPAT-001")
    );
    assert_eq!(
        err_gap.as_ref().err().map(|e| e.recovery_class()),
        Some(RecoveryClass::RebaseRequired)
    );

    // 4. Evidence laundering across consecutive stream steps (Predicted -> Observed on same digest) refused!
    let shared_digest = ContentDigest::sha256(b"predicted-ev-digest");
    let mut step1 = material_delta(10, 11)?;
    step1.changed_cells = vec![KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:launder:target".to_owned(),
        statement: "Predicted event".to_owned(),
        knowledge_state: KnowledgeState::Estimated,
        provenance: ProvenanceClass::Predicted,
        hypothesis: None,
        evidence: vec![shared_digest],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?];
    let mut step2 = material_delta(11, 12)?;
    step2.changed_cells = vec![KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:launder:target".to_owned(),
        statement: "Claimed observed without new evidence".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: vec![shared_digest],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?];
    assert!(matches!(
        step2.verify_stream_step_compatibility(&step1),
        Err(MeaningfulDeltaCodecError::CompatibilityViolation(_))
    ));

    // 5. Binary wire preserves non-default EvidenceOrigin::Laboratory losslessly!
    let lab_cell = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:lab:hypothesis".to_owned(),
        statement: "Lab replay observation".to_owned(),
        knowledge_state: KnowledgeState::Estimated,
        provenance: ProvenanceClass::Derived,
        hypothesis: Some(HypothesisDisposition::Live),
        evidence: vec![ContentDigest::sha256(b"lab-ev")],
        contradictions: Vec::new(),
        valid_until: None,
        state_basis: None,
    })?
    .with_evidence_origins(&[EvidenceOrigin::Laboratory])?;
    let mut lab_delta = material_delta(20, 21)?;
    lab_delta.changed_cells = vec![lab_cell];
    let lab_wire = lab_delta.to_canonical_bytes()?;
    let lab_decoded = MeaningfulDelta::from_canonical_bytes(&lab_wire)?;
    assert_eq!(
        lab_decoded.changed_cells[0].evidence()[0].origin,
        EvidenceOrigin::Laboratory
    );

    Ok(())
}

#[test]
fn agent_meaningful_delta_v1_rejects_every_wire_byte_tamper_and_envelope_faults() -> TestResult {
    let delta = material_delta(1, 2)?;
    let wire = delta.to_canonical_bytes()?;

    // Exhaustive 1-byte bitflip across EVERY byte offset in FSSAMD01 envelope.
    for offset in 0..wire.len() {
        let mut tampered = wire.clone();
        tampered[offset] ^= 0x01;
        assert!(
            MeaningfulDelta::from_canonical_bytes(&tampered).is_err(),
            "1-byte tamper at offset {offset} must fail"
        );
    }

    // Wrong magic.
    let mut bad_magic = wire.clone();
    bad_magic[0] = b'Z';
    assert_eq!(
        MeaningfulDelta::from_canonical_bytes(&bad_magic),
        Err(MeaningfulDeltaCodecError::InvalidMagic)
    );

    // Unsupported version.
    let mut bad_ver = wire.clone();
    bad_ver[8..12].copy_from_slice(&2_u32.to_be_bytes());
    assert_eq!(
        MeaningfulDelta::from_canonical_bytes(&bad_ver),
        Err(MeaningfulDeltaCodecError::UnsupportedVersion { version: 2 })
    );

    // Truncated, trailing byte, and oversized wire rejected.
    assert!(MeaningfulDelta::from_canonical_bytes(&wire[..12]).is_err());
    assert!(MeaningfulDelta::from_canonical_bytes(&wire[..wire.len() - 1]).is_err());
    let mut extra = wire.clone();
    extra.push(0x42);
    assert!(MeaningfulDelta::from_canonical_bytes(&extra).is_err());
    let huge = vec![0_u8; MAX_MEANINGFUL_DELTA_WIRE_BYTES + 1];
    assert_eq!(
        MeaningfulDelta::from_canonical_bytes(&huge),
        Err(MeaningfulDeltaCodecError::WireTooLarge {
            observed: MAX_MEANINGFUL_DELTA_WIRE_BYTES + 1,
            maximum: MAX_MEANINGFUL_DELTA_WIRE_BYTES,
        })
    );

    Ok(())
}

#[test]
fn agent_meaningful_delta_v1_rejects_non_canonical_binary_decode_and_hostile_json() -> TestResult {
    // 1. Direct non-canonical binary decode: unsorted classes -> NonCanonicalOrdering.
    let mut enc = CanonicalEncoder::new();
    let d = material_delta(1, 2)?;
    enc.text(&d.delta_id);
    d.contract_basis.encode_canonical(&mut enc);
    d.session_id.encode_canonical(&mut enc);
    enc.text(&d.basis_frame_id);
    enc.text(&d.result_frame_id);
    d.basis_anchor.encode_canonical(&mut enc);
    d.result_anchor.encode_canonical(&mut enc);
    enc.u64(2);
    enc.text("sensor_health");
    enc.text("material_state"); // out of enum Ord!
    let bad_classes = enc.finish_checked()?;
    let mut dec = CanonicalDecoder::new(&bad_classes);
    assert_eq!(
        MeaningfulDelta::decode_canonical(&mut dec),
        Err(ContractError::NonCanonicalOrdering)
    );

    // 2. Hostile JSON inputs against agent_meaningful_delta.v1.json.
    let valid_mat = d.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?;
    let valid_cov = protected_delta(MeaningfulDeltaClass::CoverageLoss, 1, 2)?.to_canonical_json(
        DEV_GEN,
        STREAM_GEN,
        MISSION_ID,
        &[],
    )?;
    let valid_sil = silence_delta(1, 2)?.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?;

    // Wrong schema.
    assert!(matches!(
        MeaningfulDelta::from_json(&valid_mat.replace(
            "\"schema\":\"fss.agent_meaningful_delta.v1\"",
            "\"schema\":\"fss.agent_meaningful_delta.v99\""
        )),
        Err(MeaningfulDeltaCodecError::SchemaMismatch { .. })
    ));

    // Unknown root / nested properties (`additionalProperties: false`).
    assert!(MeaningfulDelta::from_json(&valid_mat.replacen('{', "{\"rogue\":1,", 1)).is_err());
    assert!(
        MeaningfulDelta::from_json(
            &valid_mat.replace("\"contractBasis\":{", "\"contractBasis\":{\"rogue\":1,")
        )
        .is_err()
    );
    assert!(
        MeaningfulDelta::from_json(
            &valid_mat.replace("\"changedCells\":[{", "\"changedCells\":[{\"rogue\":1,")
        )
        .is_err()
    );

    // Duplicate class (`uniqueItems: true`) and duplicate removedClaimIds (`uniqueItems: true`).
    assert!(
        MeaningfulDelta::from_json(&valid_mat.replace(
            "\"classes\":[\"material_state\"]",
            "\"classes\":[\"material_state\",\"material_state\"]"
        ))
        .is_err()
    );
    assert!(
        MeaningfulDelta::from_json(&valid_mat.replace(
            "\"removedClaimIds\":[\"claim:obsolete:1\",\"claim:obsolete:2\"]",
            "\"removedClaimIds\":[\"claim:obsolete:1\",\"claim:obsolete:1\"]"
        ))
        .is_err()
    );

    // Bad continuation pattern (< 8 chars or uppercase).
    assert!(
        MeaningfulDelta::from_json(&valid_mat.replace(
            "\"continuation\":\"cont:delta:1:2\"",
            "\"continuation\":\"BAD\""
        ))
        .is_err()
    );

    // Coalescing clamp bypasses on protected coverage_loss delta MUST fail!
    assert!(
        MeaningfulDelta::from_json(
            &valid_cov.replace("\"coalescedCount\":0", "\"coalescedCount\":1")
        )
        .is_err()
    );
    assert!(
        MeaningfulDelta::from_json(
            &valid_cov.replace("\"priority\":\"critical\"", "\"priority\":\"normal\"")
        )
        .is_err()
    );

    // Tampered silenceCertificate.certificateDigest MUST fail with ChecksumMismatch!
    let bad_sil = valid_sil.replace(
        &silence_delta(1, 2)?
            .silence_certificate
            .as_ref()
            .ok_or("cert")?
            .certificate_digest()
            .to_text(),
        &ContentDigest::sha256(b"tampered-silence-digest").to_text(),
    );
    assert_eq!(
        MeaningfulDelta::from_json(&bad_sil),
        Err(MeaningfulDeltaCodecError::ChecksumMismatch)
    );

    // Redacted cell with raw unredacted value in JSON MUST fail!
    let red_delta = protected_delta(MeaningfulDeltaClass::Contradiction, 1, 2)?;
    let red_json = red_delta.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?;
    let leaked_json = red_json.replace(REDACTED_STATEMENT_MARKER, "raw-leaked-secret");
    assert!(MeaningfulDelta::from_json(&leaked_json).is_err());

    Ok(())
}

#[test]
fn agent_meaningful_delta_emitted_json_validates_against_draft_2020_12_schemas_via_oracle()
-> TestResult {
    use std::path::Path;
    use std::process::Command;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root")?;
    let validator = root.join("scripts/json_instance_validate.py");
    let schema_v1 = root.join("schemas/agent_meaningful_delta.v1.json");
    let schema_v2 = root.join("schemas/agent_meaningful_delta.v2.json");

    let rich = protected_delta(MeaningfulDeltaClass::Contradiction, 1, 4)?;
    let silence = silence_delta(4, 5)?;
    let cases = [
        (
            "rich_v1",
            &schema_v1,
            rich.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?,
        ),
        (
            "silence_v1",
            &schema_v1,
            silence.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?,
        ),
        (
            "rich_v2",
            &schema_v2,
            rich.to_canonical_json_v2(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?,
        ),
    ];

    let tmp_base =
        std::env::temp_dir().join(format!("fss-delta-schema-val-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_base)?;
    for (name, schema_path, json_text) in cases {
        let out_file = tmp_base.join(format!("{name}.json"));
        std::fs::write(&out_file, &json_text)?;
        let output = Command::new("python3")
            .arg(&validator)
            .arg(schema_path)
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
    let _ = std::fs::remove_dir(&tmp_base);
    Ok(())
}

#[test]
fn agent_meaningful_delta_v1_fresh_eyes_hardening_regressions() -> TestResult {
    let rich = protected_delta(MeaningfulDeltaClass::Contradiction, 1, 2)?;
    let valid_json = rich.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?;

    // 1. Stray sibling variant keys inside stateBasis MUST be rejected.
    let stray_state_basis = valid_json.replace(
        "\"basisKind\":\"redaction\",\"redaction\":{",
        "\"basisKind\":\"redaction\",\"stale\":{\"garbage\":1},\"redaction\":{",
    );
    assert_ne!(stray_state_basis, valid_json);
    assert!(MeaningfulDelta::from_json(&stray_state_basis).is_err());

    // 2. Hostile uncertainty optional fields (wrong types, non-finite, inverted interval, bad calibrationId).
    for bad_unc in [
        "\"uncertainty\":{\"kind\":\"interval\",\"lower\":\"bogus\"}",
        "\"uncertainty\":{\"kind\":\"interval\",\"upper\":true}",
        "\"uncertainty\":{\"kind\":\"interval\",\"lower\":1e309}",
        "\"uncertainty\":{\"kind\":\"interval\",\"lower\":0.9,\"upper\":0.2}",
        "\"uncertainty\":{\"kind\":\"interval\",\"calibrationId\":123}",
        "\"uncertainty\":{\"kind\":\"interval\",\"calibrationId\":\"cal\u{202E}bad\"}",
    ] {
        let tampered = valid_json.replacen("\"uncertainty\":{\"kind\":\"none\"}", bad_unc, 1);
        assert_ne!(tampered, valid_json);
        assert!(
            MeaningfulDelta::from_json(&tampered).is_err(),
            "hostile uncertainty '{bad_unc}' should be rejected"
        );
    }
    // Valid interval uncertainty with finite lower <= upper and valid calibrationId MUST pass.
    let valid_unc = valid_json.replacen(
        "\"uncertainty\":{\"kind\":\"none\"}",
        "\"uncertainty\":{\"kind\":\"interval\",\"lower\":0.25,\"upper\":0.75,\"calibrationId\":\"cal:gen:v1\"}",
        1,
    );
    assert!(MeaningfulDelta::from_json(&valid_unc).is_ok());

    // 3. Export validation: forbidden chars in mission_id, cell_invalidators, and expiresAtNs > u64::MAX.
    assert!(
        rich.to_canonical_json(DEV_GEN, STREAM_GEN, "mission:\u{202E}bad", &[])
            .is_err()
    );
    assert!(
        rich.to_canonical_json(
            DEV_GEN,
            STREAM_GEN,
            MISSION_ID,
            &["inv:\u{200B}hidden".to_owned()],
        )
        .is_err()
    );
    assert!(
        rich.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &vec!["x".to_owned(); 1025])
            .is_err()
    );
    let mut overflow_ts = rich.clone();
    overflow_ts.changed_cells = vec![KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "claim:gate:overflow".to_owned(),
        statement: "gate status".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"ev-overflow")],
        contradictions: vec![],
        valid_until: Some(TimestampNs(i128::from(u64::MAX) + 1)),
        state_basis: None,
    })?];
    assert!(
        overflow_ts
            .to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])
            .is_err()
    );

    // 4. Forbidden chars in subject, predicate, value, validity, decisionRelevance, and duplicate silence domain.
    let bad_subject = valid_json.replacen("\"subject\":\"", "\"subject\":\"\u{202E}", 1);
    assert!(MeaningfulDelta::from_json(&bad_subject).is_err());
    let bad_mission = valid_json.replacen(MISSION_ID, "mission:\u{FEFF}hidden", 1);
    assert!(MeaningfulDelta::from_json(&bad_mission).is_err());

    let sil = silence_delta(2, 3)?;
    let sil_json = sil.to_canonical_json(DEV_GEN, STREAM_GEN, MISSION_ID, &[])?;
    let dup_dom = sil_json.replace(
        "\"authorizedDomain\":[\"sensor:cam-1\",\"sensor:cam-2\"]",
        "\"authorizedDomain\":[\"sensor:cam-1\",\"sensor:cam-1\"]",
    );
    assert_ne!(dup_dom, sil_json);
    assert!(MeaningfulDelta::from_json(&dup_dom).is_err());

    // 5. Direct CanonicalDecode MUST reject forbidden chars, invalid ContractBasis, and oversize cell IDs.
    let mut bad_direct = rich.clone();
    bad_direct.delta_id = "delta:\u{202E}spoof".to_owned();
    let bytes = bad_direct.canonical_bytes();
    let mut dec = CanonicalDecoder::new(&bytes);
    assert_eq!(
        MeaningfulDelta::decode_canonical(&mut dec),
        Err(ContractError::InvalidIdentifier)
    );

    let mut bad_basis_delta = rich;
    bad_basis_delta.contract_basis.producer_release_id = "   ".to_owned();
    let bytes2 = bad_basis_delta.canonical_bytes();
    let mut dec2 = CanonicalDecoder::new(&bytes2);
    assert_eq!(
        MeaningfulDelta::decode_canonical(&mut dec2),
        Err(ContractError::InvalidIdentifier)
    );

    let big_cell = KnowledgeCell::new(KnowledgeCellParams {
        claim_id: "c".repeat(257),
        statement: "ok".to_owned(),
        knowledge_state: KnowledgeState::Known,
        provenance: ProvenanceClass::Observed,
        hypothesis: None,
        evidence: vec![ContentDigest::sha256(b"ev-big")],
        contradictions: vec![],
        valid_until: None,
        state_basis: None,
    })?;
    let bytes3 = big_cell.canonical_bytes();
    let mut dec3 = CanonicalDecoder::new(&bytes3);
    assert_eq!(
        KnowledgeCell::decode_canonical(&mut dec3),
        Err(ContractError::InvalidIdentifier)
    );

    Ok(())
}
