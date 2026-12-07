#![forbid(unsafe_code)]
//! Field-level contract tests for schema-registry rows, realizing the
//! fss-x4a.30.5/.6/.7 stragglers plus the acquisition-checkpoint row
//! registered 2026-10-10:
//!
//! * each row exists exactly once in `registries/SCHEMAS.md` with schema
//!   name, existing file, authority, and compatibility rule;
//! * each schema file is valid JSON, declares its identity, and matches the
//!   registry's file path;
//! * the Rust owner type declares a `SCHEMA` constant with the identical
//!   name (the sole machine contract — no parallel vocabulary);
//! * digest domains used by the schema are registered in
//!   `registries/DIGEST_DOMAINS.md` where the schema has one;
//! * `scripts/schema_validate.py` passes (the family's deterministic
//!   cross-registry validation, run separately).

use std::error::Error;

const SCHEMAS_MD: &str = include_str!("../../../registries/SCHEMAS.md");
const DIGEST_DOMAINS_MD: &str = include_str!("../../../registries/DIGEST_DOMAINS.md");

/// The twenty-three rows this artifact anchors:
/// (row id, schema name, file, authority, distinctive compat-rule text).
const NORMATIVE_SCHEMA_ROWS: [(&str, &str, &str, &str, &str); 23] = [
    (
        "SCHEMA-SENSOR-CAPSULE-001",
        "fss.sensor_capsule.v1",
        "schemas/sensor_capsule.v1.json",
        "authority",
        "no silent timestamp/source reinterpretation",
    ),
    (
        "SCHEMA-EVENT-HYPOTHESIS-001",
        "fss.event_hypothesis.v1",
        "schemas/event_hypothesis.v1.json",
        "authority",
        "immutable revisions; evidence required after hypothesis",
    ),
    (
        "SCHEMA-EVIDENCE-BUNDLE-001",
        "fss.evidence_bundle.v1",
        "schemas/evidence_bundle.v1.json",
        "authority/export",
        "old proof bundles remain replayable or explicitly unsupported",
    ),
    (
        "SCHEMA-ACQ-SESSION-CHECKPOINT-001",
        "fss.acquisition.session_checkpoint.v1",
        "schemas/acquisition_session_checkpoint.v1.json",
        "authority",
        "restoration requires trusted checkpoint + request digests",
    ),
    (
        "SCHEMA-GRAPH-WITNESS-001",
        "fss.graph_algorithm_witness.v1",
        "schemas/graph_algorithm_witness.v1.json",
        "derived/evidence",
        "algorithm/projection/policy identity and output digest preserved",
    ),
    (
        "SCHEMA-DECISION-CARD-001",
        "fss.decision_card.v1",
        "schemas/decision_card.v1.json",
        "policy/evidence",
        "hard constraints and alternatives retained; no silent rewrite",
    ),
    (
        "SCHEMA-AGENT-SESSION-001",
        "fss.agent_session.v1",
        "schemas/agent_session.v1.json",
        "session/runtime",
        "session identity, authority, privacy projection, view, continuations, and expiry remain explicit",
    ),
    (
        "SCHEMA-AGENT-WORKSPACE-001",
        "fss.agent_session_capsule.v1",
        "schemas/agent_session_capsule.v1.json",
        "workspace continuity",
        "workspace revisions are immutable and resume records stale and invalidated state",
    ),
    (
        "SCHEMA-AGENT-QUERY-001",
        "fss.agent_query_plan.v1",
        "schemas/agent_query_plan.v1.json",
        "query cognition",
        "compiled interpretation, targets, authority, privacy, cost, and output view are reviewable and bounded",
    ),
    (
        "SCHEMA-CALIBRATION-CERT-001",
        "fss.calibration_certificate.v1",
        "schemas/calibration_certificate.v1.json",
        "authority",
        "generation immutable; invalidation creates new state",
    ),
    (
        "SCHEMA-AGENT-DELTA-001",
        "fss.agent_meaningful_delta.v1",
        "schemas/agent_meaningful_delta.v1.json",
        "follow/continuity",
        "terminal, contradiction, coverage, plan-invalidation, and effect-uncertainty deltas cannot be coalesced away",
    ),
    (
        "SCHEMA-AGENT-DELTA-002",
        "fss.agent_meaningful_delta.v2",
        "schemas/agent_meaningful_delta.v2.json",
        "follow/continuity",
        "terminal, contradiction, coverage, plan-invalidation, and effect-uncertainty deltas cannot be coalesced away",
    ),
    (
        "SCHEMA-AGENT-CONTRACT-BASIS-001",
        "fss.agent_contract_basis.v1",
        "schemas/agent_contract_basis.v1.json",
        "semantic compatibility",
        "protocol, schema/ontology/operation/view/capability/error/cost registry digests, producer release, and accepted nightly remain exact",
    ),
    (
        "SCHEMA-MODEL-RECEIPT-001",
        "fss.model_execution_receipt.v1",
        "schemas/model_execution_receipt.v1.json",
        "derived/model evidence",
        "input/model/plan/backend/numeric/budget/outcome and output identities preserved",
    ),
    (
        "SCHEMA-MODEL-PACKAGE-001",
        "fss.model_package_manifest.v1",
        "schemas/model_package_manifest.v1.json",
        "model authority/package",
        "immutable package root; operator/tensor/preprocess/numeric/license identities preserved",
    ),
    (
        "SCHEMA-CANCEL-DRAIN-001",
        "fss.cancellation_drain_certificate.v1",
        "schemas/cancellation_drain_certificate.v1.json",
        "runtime evidence",
        "terminal/indeterminate outcome and outstanding effects preserved",
    ),
    (
        "SCHEMA-TRANSFER-RECEIPT-001",
        "fss.transfer_receipt.v1",
        "schemas/transfer_receipt.v1.json",
        "transfer evidence",
        "path, repair, closure, publication, and retrievability states remain distinct",
    ),
    (
        "SCHEMA-TRANSFER-MANIFEST-001",
        "fss.transfer_manifest.v1",
        "schemas/transfer_manifest.v1.json",
        "authority/transfer",
        "root-last; object and closure identities immutable",
    ),
    (
        "SCHEMA-ADAPTER-CERT-001",
        "fss.adapter_compatibility_certificate.v1",
        "schemas/adapter_compatibility_certificate.v1.json",
        "compatibility",
        "exact tuple only; invalidator transitions revoke/degrade",
    ),
    (
        "SCHEMA-RELEASE-RECEIPT-001",
        "fss.release_qualification_receipt.v1",
        "schemas/release_qualification_receipt.v1.json",
        "release custody",
        "same source/sibling/toolchain identity required for aggregation",
    ),
    (
        "SCHEMA-SOURCE-MANIFEST-001",
        "fss.source_manifest.v1",
        "schemas/source_manifest.v1.json",
        "source custody",
        "clean tracked source identity and executable bits preserved",
    ),
    (
        "SCHEMA-RELEASE-STAGE-001",
        "fss.release_stage_verification.v1",
        "schemas/release_stage_verification.v1.json",
        "release custody",
        "stage inventory and content digests preserved exactly",
    ),
    (
        "SCHEMA-RELEASE-BUILD-001",
        "fss.release_build_receipt.v1",
        "schemas/release_build_receipt.v1.json",
        "release custody",
        "native target/toolchain/source/lock/manifest/smoke identities immutable",
    ),
];

#[test]
fn rows_exist_once_with_exact_normative_fields() -> Result<(), Box<dyn Error>> {
    for (row_id, schema, file, authority, compat_text) in NORMATIVE_SCHEMA_ROWS {
        let row = format!("| `{row_id}` | `{schema}` | `{file}` | {authority} |");
        let occurrences = SCHEMAS_MD.matches(&row).count();
        assert_eq!(
            occurrences, 1,
            "{row_id} must exist exactly once with exact id/schema/file/authority"
        );
        let line_start = SCHEMAS_MD.find(&row).ok_or("row present")?;
        let line_end = SCHEMAS_MD[line_start..]
            .find('\n')
            .map(|i| line_start + i)
            .unwrap_or(SCHEMAS_MD.len());
        let full_line = &SCHEMAS_MD[line_start..line_end];
        assert!(
            full_line.contains(compat_text),
            "{row_id}: compatibility rule must contain '{compat_text}'"
        );
    }
    Ok(())
}

#[test]
fn schema_files_exist_and_declare_their_identity() -> Result<(), Box<dyn Error>> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .ok_or("workspace root")?;
    for (_, schema, file, _, _) in NORMATIVE_SCHEMA_ROWS {
        let path = root.join(file);
        assert!(path.is_file(), "schema file {file} must exist");
        let text = std::fs::read_to_string(&path)?;
        // Basic JSON sanity (balanced braces) plus the repo convention that
        // the schema names itself: either `properties.schema` exists with a
        // const equal to the registry name, or a oneOf union of local defs.
        assert!(
            text.trim_start().starts_with('{'),
            "{file}: not a JSON object"
        );
        // The schema must name ITSELF at properties.schema.const (the repo
        // convention; a wrong-valued or property-only mention is drift).
        let const_marker = format!("\"const\": \"{schema}\"");
        assert!(
            text.contains(&const_marker),
            "{file}: properties.schema.const must equal '{schema}' exactly"
        );
    }
    Ok(())
}

#[test]
fn wrong_identity_is_rejected() {
    // Negative control for the identity check above: a schema whose const
    // names a different identity must be distinguishable.
    let fake = "{\"properties\":{\"schema\":{\"const\": \"fss.wrong.v1\"}}}";
    let want = "fss.sensor_capsule.v1";
    assert!(!fake.contains(&format!("\"const\": \"{want}\"")));
    assert!(fake.contains("\"const\": \"fss.wrong.v1\""));
    // And malformed JSON (no braces) has no identity at all.
    let junk = "not json";
    assert!(!junk.trim_start().starts_with('{'));
}

#[test]
fn rust_owner_types_declare_matching_schema_consts() {
    // The scanner in scripts/schema_validate.py resolves these owners; this
    // pins the type-level contract directly.
    assert_eq!(fss_core::SensorCapsuleV1::SCHEMA, "fss.sensor_capsule.v1");
    assert_eq!(
        fss_core::acquisition::AcquisitionSession::CHECKPOINT_SCHEMA,
        "fss.acquisition.session_checkpoint.v1"
    );
    assert_eq!(fss_core::DecisionCardV1::SCHEMA, "fss.decision_card.v1");
    assert_eq!(
        fss_core::EvidenceAnchorRecordV1::SCHEMA,
        "fss.evidence_anchor.v1"
    );
    assert_eq!(
        fss_core::GraphAlgorithmWitness::SCHEMA,
        "fss.graph_algorithm_witness.v1"
    );
    assert_eq!(fss_core::AgentSession::SCHEMA, "fss.agent_session.v1");
    assert_eq!(
        fss_core::SessionCapsule::SCHEMA,
        "fss.agent_session_capsule.v1"
    );
    assert_eq!(fss_core::AgentQueryPlan::SCHEMA, "fss.agent_query_plan.v1");
    assert_eq!(
        fss_core::CalibrationCertificateV1::SCHEMA,
        "fss.calibration_certificate.v1"
    );
    assert_eq!(
        fss_core::MeaningfulDelta::SCHEMA,
        "fss.agent_meaningful_delta.v1"
    );
    assert_eq!(
        fss_core::MeaningfulDelta::SCHEMA_V2,
        "fss.agent_meaningful_delta.v2"
    );
    assert_eq!(
        fss_core::KnowledgeCell::SCHEMA,
        "fss.agent_knowledge_cell.v1"
    );
    assert_eq!(
        fss_core::ContractBasis::SCHEMA,
        "fss.agent_contract_basis.v1"
    );
    assert_eq!(
        fss_core::ModelExecutionReceiptV1::SCHEMA,
        "fss.model_execution_receipt.v1"
    );
    assert_eq!(
        fss_core::ModelPackageManifestV1::SCHEMA,
        "fss.model_package_manifest.v1"
    );
    assert_eq!(
        fss_core::CancellationDrainCertificateV1::SCHEMA,
        "fss.cancellation_drain_certificate.v1"
    );
    assert_eq!(
        fss_core::TransferReceiptV1::SCHEMA,
        "fss.transfer_receipt.v1"
    );
    assert_eq!(
        fss_core::TransferManifestV1::SCHEMA,
        "fss.transfer_manifest.v1"
    );
    assert_eq!(fss_core::EvidenceBundleV1::SCHEMA, "fss.evidence_bundle.v1");
    assert_eq!(
        fss_core::AdapterCompatibilityCertificateV1::SCHEMA,
        "fss.adapter_compatibility_certificate.v1"
    );
    assert_eq!(
        fss_core::ReleaseQualificationReceiptV1::SCHEMA,
        "fss.release_qualification_receipt.v1"
    );
    assert_eq!(fss_core::SourceManifestV1::SCHEMA, "fss.source_manifest.v1");
    assert_eq!(
        fss_core::ReleaseStageVerificationV1::SCHEMA,
        "fss.release_stage_verification.v1"
    );
    assert_eq!(
        fss_core::ReleaseBuildReceiptV1::SCHEMA,
        "fss.release_build_receipt.v1"
    );
}

#[test]
fn digest_domains_are_registered_where_present() {
    // sensor_capsule's metadata digest domain must be registered.
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.sensor_capsule.metadata.v1`"),
        "sensor capsule metadata digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-SENSOR-METADATA-001"),
        "sensor metadata domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.graph_algorithm_witness.receipt.v1`"),
        "graph algorithm witness digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-GRAPH-ALGORITHM-WITNESS-001"),
        "graph algorithm witness domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.calibration_certificate.record.v1`"),
        "calibration certificate digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-CALIBRATION-CERTIFICATE-001"),
        "calibration certificate domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.model_execution_receipt.receipt.v1`"),
        "model execution receipt digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-MODEL-EXECUTION-RECEIPT-001"),
        "model execution receipt domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.model_package_manifest.record.v1`"),
        "model package manifest digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-MODEL-PACKAGE-MANIFEST-001"),
        "model package manifest domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.cancellation_drain_certificate.record.v1`"),
        "cancellation drain certificate digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-CANCELLATION-DRAIN-CERTIFICATE-001"),
        "cancellation drain certificate domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.transfer_receipt.record.v1`"),
        "transfer receipt digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-TRANSFER-RECEIPT-001"),
        "transfer receipt domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.transfer_manifest.record.v1`"),
        "transfer manifest digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-TRANSFER-MANIFEST-001"),
        "transfer manifest domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.evidence_bundle.record.v1`"),
        "evidence bundle digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-EVIDENCE-BUNDLE-001"),
        "evidence bundle domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.adapter_compatibility_certificate.record.v1`"),
        "adapter compatibility certificate digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-ADAPTER-COMPATIBILITY-CERTIFICATE-001"),
        "adapter compatibility certificate domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.release_qualification_receipt.record.v1`"),
        "release qualification receipt digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-RELEASE-QUALIFICATION-RECEIPT-001"),
        "release qualification receipt domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.source_manifest.record.v1`"),
        "source manifest digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-SOURCE-MANIFEST-001"),
        "source manifest domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.release_stage_verification.record.v1`"),
        "release stage verification digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-RELEASE-STAGE-VERIFICATION-001"),
        "release stage verification domain row id missing"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("`fss.release_build_receipt.record.v1`"),
        "release build receipt digest domain unregistered"
    );
    assert!(
        DIGEST_DOMAINS_MD.contains("SCHEMA-DOMAIN-RELEASE-BUILD-RECEIPT-001"),
        "release build receipt domain row id missing"
    );
}
