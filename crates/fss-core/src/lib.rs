#![forbid(unsafe_code)]
//! Dependency-free semantic reference contracts for Franken Surveillance System.
//!
//! This crate owns deterministic identities, canonical encoding, append-only evidence
//! state, witnessed absence, event semantics, effect reconciliation, and the first
//! agent-facing situation and handoff objects. It performs no device I/O and invokes
//! no foreign runtime.

pub mod abstraction;
pub mod acquisition;
pub mod adapter_compatibility_certificate;
/// Audio opt-in and hard-off governance contract (DOC-010, §12.8, §22.3, PRIV-009, RISK-028).
pub mod audio_governance;
mod agent;
pub mod agent_cognitive;
pub mod agent_cognitive_context;
pub mod agent_contracts;
pub mod agent_investigation;
pub mod agent_operation;
pub mod agent_query_plan;
pub mod agent_records;
pub mod agent_request;
pub mod agent_response;
pub mod agent_view;
pub mod agent_workspace;
pub mod belief;
pub mod belief_verification;
pub mod calibration_certificate;
pub mod cancellation_drain_certificate;
mod canonical;
/// Deterministic public claim scope, evidence, exclusion, and expiry evaluator (FSS-195).
pub mod claim_evaluator;
mod compression;
pub mod config_lifecycle;
mod context_binding;
mod context_binding_metadata;
mod continuation;
mod contract;
pub mod contract_basis;
pub mod decision_card;
pub mod decision_card_v1;
mod delta;
mod digest;
pub mod durable;
pub mod effect;
pub mod event;
pub mod event_store;
mod evidence;
pub mod evidence_bundle;
pub mod experiment;
pub mod familiarity;
pub mod graph_witness;
pub mod hydration;
pub mod identity;
mod ids;
/// Shared bounded pure JSON parsing for control, integration, and report input.
pub mod json_input;
/// Cross-kernel media contracts and limits (FSS-052).
pub mod media_kernel;
/// Canonical MediaDerivativeReceipt lineage, DAG composition, and root-last store (DOC-041).
pub mod media_derivative;
/// Registered media pressure degradation ladder (FSS-121 / INV-040).
pub mod media_pressure;
pub mod model_execution_receipt;
pub mod model_package_manifest;
pub mod negative_evidence;
pub mod network_zones;
mod outcome;
pub mod pricing;
mod projection;
pub mod region;
pub mod release_build_receipt;
pub mod release_qualification_receipt;
pub mod release_stage_verification;
pub mod secret_vault;
/// Pure-Rust zero-Serde domain contracts for semantic observers (`SSO-02`).
pub mod semantic_observer;
pub mod sensor_capsule;
/// Deterministic `SLO-AGENT-ACCRETION-001` held-out memory/procedure accretion qualification & `GATE-115` verifier (`fss-x4a.30.78`).
pub mod slo_agent_accretion_001;
/// Deterministic `SLO-AGENT-COMPRESSION-001` semantic-compression preservation qualification & `GATE-115` verifier (`fss-x4a.30.75`).
pub mod slo_agent_compression_001;
/// Deterministic `SLO-AGENT-DECISION-001` paired decision non-inferiority & cognitive-cost qualification & `GATE-115` verifier (`fss-x4a.30.79`).
pub mod slo_agent_decision_001;
/// Deterministic `SLO-AGENT-RESUME-001` local resume/rebase latency, staleness, and affordance qualification & `GATE-115` verifier (`fss-x4a.30.81`).
pub mod slo_agent_resume_001;
/// Deterministic `SLO-AGENT-ROBUSTNESS-001` possible-world preservation and affordance robustness qualification & `GATE-115` verifier (`fss-x4a.30.80`).
pub mod slo_agent_robustness_001;
/// Deterministic `SLO-COST-001` cognition cost/camera-month qualification & `GATE-120` verifier (`fss-x4a.30.66`).
pub mod slo_cost_001;
/// Deterministic `SLO-COST-002` archive cost & dated provider-pricing qualification & `GATE-040` verifier (`fss-x4a.30.67`).
pub mod slo_cost_002;
/// Deterministic `SLO-QUERY-001` bounded event-status query qualification & `GATE-110` verifier (`fss-x4a.30.61`).
pub mod slo_query_001;
pub mod source_manifest;
pub mod telemetry;
pub mod temporal_verifier;
pub mod test_event;
/// Shared pure-Rust lexical sanitizer, numeric taint check, and endpoint URL secret gate (`SSO-02`, `INV-018`).
pub mod text_sanitize;
mod time;
pub mod transfer_manifest;
pub mod transfer_receipt;

pub use abstraction::{
    AGENT_ABSTRACTION_FREEZE_DIGEST, AGENT_ABSTRACTION_GENERATION,
    AGENT_ABSTRACTIONS_FREEZE_DIGEST, AGENT_ABSTRACTIONS_GENERATION, AgentAbstractionLayer,
    AuthoritativeLedger, AuthorityAnchor, AuthorityContext, CANONICAL_LAYERS, CurrentAnchorSource,
    DERIVED_BELIEF_DOMAIN, DERIVED_BELIEF_RECEIPT_DOMAIN, DerivationInputs, DerivedBelief,
    DerivedBeliefParams, MAX_DERIVED_BELIEF_CONTRADICTIONS, MAX_DERIVED_BELIEF_EVIDENCE,
    NegativeReadClaim, NegativeReadOutcome, RUNTIME_AUTHORITY_DOMAIN, RuntimeAuthorityAndCustody,
    RuntimeAuthorityAndCustodyRecord, RuntimeAuthorityParams, RuntimeAuthorityRecord, RuntimeGrant,
    SOURCE_EVIDENCE_RECORD_FORMAT_VERSION, SourceEvidenceClassification, SourceEvidenceParams,
    SourceEvidenceRecord, WorldFact, WorldFactKind, evaluate_negative_read,
};

pub use agent::{
    ActionAffordance, AffordanceClass, ContractBasis, ContractBasisRegistryBytes, EvidenceOrigin,
    EvidenceReference, HandoffCapsule, HandoffPublishParams, KnowledgeCell, KnowledgeCellParams,
    KnowledgeStateBasis, LABORATORY_PROVENANCE_MARKER, MissionLifecycleState, PossibleWorld,
    REDACTED_STATEMENT_MARKER, ReconciliationBasis, ReconciliationBranch, RedactionMarker,
    RedactionReason, SituationCapsule, SituationFrame, StaleBasis, UnknownReason, WorldEnvelope,
};
pub use agent_cognitive::{
    AgentCognitiveEnvelope, CognitiveAnswerClass, EnvelopeBudget, EnvelopeContinuity,
    EnvelopeCoverage, EnvelopeEpistemic, EnvelopeProposition,
};
pub use agent_cognitive_context::AgentCognitiveEnvelopeV2;
pub use agent_contracts::{
    AGENT_SESSION_FORMAT_VERSION, AGENT_SESSION_WIRE_MAGIC, AgentContractCodecError, AgentSession,
    AgentSessionParams, MAX_AGENT_SESSION_CAPABILITIES, MAX_AGENT_SESSION_CONTINUATIONS,
    MAX_AGENT_SESSION_PRIVACY_SCOPES, MAX_AGENT_SESSION_SUBSCRIPTIONS, MAX_AGENT_SESSION_SYMBOLS,
    MAX_AGENT_SESSION_TOKEN_BUDGET, MAX_AGENT_SESSION_WIRE_BYTES, MAX_CAPSULE_EPISTEMIC_DEBT,
    MAX_CAPSULE_ITEM_BYTES, MAX_CAPSULE_LIST_ITEMS, MAX_SESSION_CAPSULE_WIRE_BYTES,
    MissionContract, MissionContractParams, MissionState, NO_ACKNOWLEDGED_SITUATION_REASON,
    ObjectiveContract, ObjectiveContractParams, ObjectiveScope, SESSION_CAPSULE_FORMAT_VERSION,
    SESSION_CAPSULE_WIRE_MAGIC, SessionCapsule, SessionCapsuleParams,
};
pub use agent_investigation::{
    CaseDiscriminator, CaseHypothesis, INVESTIGATION_STATE_DIGEST_DOMAIN, InvestigationLifecycle,
    InvestigationState, InvestigationStateParams, KnownStatement,
};
pub use agent_operation::{
    AgentOperation, BasisRegistryKind, COMMIT_RECEIPT_DIGEST_DOMAIN, CancelStage,
    CancellationRecord, CapabilityList, CommitReceipt, DOCTOR_REPORT_DIGEST_DOMAIN,
    DiagnosisDomain, DoctorReport, EXPLAIN_RECEIPT_DIGEST_DOMAIN, ExplainQuestion, ExplainReceipt,
    FEEDBACK_PROPOSAL_DIGEST_DOMAIN, FeedbackKind, FeedbackProposal, FollowBatchPlan,
    FollowWakeContract, INVESTIGATION_CASE_DIGEST_DOMAIN, InvestigationCaseState,
    OPERATION_REGISTRY_GENERATION, OPERATION_ROW_DIGEST_DOMAIN, ORIENT_PROJECTION_DIGEST_DOMAIN,
    OperationMode, OperationRetryClass, OrientBudget, OrientOmission, OrientOmissionTarget,
    OrientProjection, OrientSection, PREPARED_PLAN_DIGEST_DOMAIN, PreparedPlan, PreparedPlanStep,
    QUERY_READ_RECEIPT_DIGEST_DOMAIN, QueryReadReceipt, REGISTERED_OPERATION_COUNT,
    REGISTERED_OPERATION_GATE, RepairAffordance, ResponseSchemaList, ResumeAssessment,
    ResumeInvalidation, RetryClassList, WaitWake, WaitWakeContract, admit_commit,
    admit_follow_read, admit_handoff, admit_query_read, advance_follow_cursor,
    classify_session_resume, orient_projection, require_reconciliation_before_retry,
};
pub use agent_query_plan::{
    AGENT_QUERY_PLAN_FORMAT_VERSION, AGENT_QUERY_PLAN_WIRE_MAGIC, AgentQueryPlan,
    AgentQueryPlanCodecError, MAX_AGENT_QUERY_PLAN_WIRE_BYTES, QueryCompletenessRequested,
    QueryInterpretation,
};
pub use agent_records::{
    AgentFinding, AttributionCauseClass, AttributionHypothesis, EpisodeOutcome,
    EpisodeOutcomeState, EpisodePrediction, EvidenceStrength, ExecutionEpisode, ExperienceCapsule,
    LearningClass, LearningProposal, PromotionState, WorkClaim, WorkClaimState,
};
pub use agent_request::{
    AgentRequestEnvelope, AgentRequestEnvelopeParams, PrivacyProjection, RequestTaint,
};
pub use agent_response::{
    AgentResponseEnvelope, ExecutionBoundary, ResponseOutcome, ResponseSafeRetry, ResponseTaskState,
};
pub use agent_view::{
    AgentView, REGISTERED_VIEW_COUNT, REGISTERED_VIEW_GATE, VIEW_ROW_DIGEST_DOMAIN, ViewSectionList,
};
pub use agent_workspace::{
    AgentFeedbackProposal, CompetitionPolicy, ControlEdge, ControlPlan, ControlStep,
    ControlStepKind, FeedbackPrivacyClass, FeedbackProposalKind, HypothesisWorkspace,
    RequestedDisposition, StepReversibility, StepRisk, StepRobustness, WorkspaceHypothesis,
    WorkspaceHypothesisStatus,
};
pub use belief::{
    BELIEF_INTERVAL_DOMAIN, BeliefError, BeliefInterval, CONTRADICTION_DOMAIN, Contradiction,
    ContradictionParams, MAX_CLAIM_ID_LEN, MAX_CONFLICTING_EVIDENCE, MAX_CONTRADICTION_ID_LEN,
    MAX_FAILURE_DOMAINS, MAX_STATEMENT_LEN, MAX_UNRESOLVED_WORLDS, MAX_WORLD_ID_LEN,
    MICRO_DENOMINATOR, MIN_CONFLICTING_EVIDENCE, MIN_FAILURE_DOMAINS, MIN_UNRESOLVED_WORLDS,
};
pub use calibration_certificate::{
    CALIBRATION_CERT_FORMAT_VERSION, CALIBRATION_CERT_WIRE_MAGIC, CalibrationCertificateCodecError,
    CalibrationCertificateV1, CalibrationCertificateV1Params, CalibrationCoverageV1,
    CalibrationResidualsV1, CalibrationSensorEntryV1, CalibrationSensorEntryV1Params,
    CalibrationTransitionKind, CalibrationValidityV1, MAX_CALIBRATION_CERT_ID_LEN,
    MAX_CALIBRATION_CERT_INVALIDATORS, MAX_CALIBRATION_CERT_SENSORS,
    MAX_CALIBRATION_CERT_WIRE_BYTES, MAX_CALIBRATION_INVALIDATOR_LEN,
    MAX_CALIBRATION_SENSOR_ID_LEN, MAX_CALIBRATION_UNCERTAINTY_LEN,
    MAX_CALIBRATION_WORLD_FRAME_LEN, MIN_CALIBRATION_UNCERTAINTY_LEN,
};
pub use cancellation_drain_certificate::{
    CANCEL_DRAIN_CERT_FORMAT_VERSION, CANCEL_DRAIN_CERT_WIRE_MAGIC, CancelDrainOutcomeV1,
    CancelDrainTimestampV1, CancellationDrainCertificateError, CancellationDrainCertificateV1,
    DrainPotentialSampleV1, MAX_CANCEL_DRAIN_CHILDREN, MAX_CANCEL_DRAIN_LONG_BYTES,
    MAX_CANCEL_DRAIN_POTENTIAL_SAMPLES, MAX_CANCEL_DRAIN_REASON_CHAIN,
    MAX_CANCEL_DRAIN_SHORT_BYTES, MAX_CANCEL_DRAIN_WIRE_BYTES,
};
pub use canonical::{
    CANONICAL_FORMAT_MAGIC, CANONICAL_VERSION_1, CanonicalDecode, CanonicalDecoder,
    CanonicalEncode, CanonicalEncoder, CanonicalVersionEnvelope, MAX_CANONICAL_BYTES_LEN,
    MAX_CANONICAL_TEXT_BYTES,
};
pub use compression::SemanticCompressionReceipt;
pub use context_binding::{
    ContextBindingError, ContextExpansionBinding, ContextExpansionBindingSet,
    SemanticHandleReference,
};
pub use continuation::*;
pub use contract::{
    BudgetDimension, BudgetError, BudgetLogRecord, BudgetQuantitiesSpec, BudgetQuantity,
    BudgetVector, BudgetVectorBuilder, BudgetVectorSpec, Completeness, ContractError,
    EvidenceClass, HypothesisDisposition, KnowledgeState, Plane, ProvenanceClass, RecoveryClass,
    RuntimeOutcome,
};
pub use contract_basis::{
    BasisCompatibility, CANONICAL_ONTOLOGY_GENERATION_ID, CANONICAL_PRODUCER_RELEASE_ID,
    CANONICAL_SEMANTIC_PROTOCOL, CONTRACT_BASIS_FORMAT_VERSION, CONTRACT_BASIS_MAGIC,
    CompatibilityResult, ContractBasisError, ContractBasisRefusal, MAX_CONTRACT_BASIS_BINARY_BYTES,
    MIN_CONTRACT_BASIS_BINARY_BYTES, REFERENCE_CAPABILITY_REGISTRY_DIGEST,
    REFERENCE_CONTRACT_BASIS_CANONICAL_DIGEST, REFERENCE_CONTRACT_BASIS_FREEZE_DIGEST,
    REFERENCE_CONTRACT_BASIS_GENERATION, REFERENCE_COST_REGISTRY_DIGEST,
    REFERENCE_ERROR_REGISTRY_DIGEST, REFERENCE_OPERATION_REGISTRY_DIGEST, SCHEMA_CONTRACT_BASIS,
    SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V1, SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V2,
    SUPERSEDED_CAPABILITY_REGISTRY_DIGEST_V3,
    SUPERSEDED_CONTRACT_BASIS_CANONICAL_DIGEST_CAPABILITIES_V1,
    SUPERSEDED_CONTRACT_BASIS_CANONICAL_DIGEST_CAPABILITIES_V2,
    SUPERSEDED_CONTRACT_BASIS_CANONICAL_DIGEST_CAPABILITIES_V3,
    SUPERSEDED_CONTRACT_BASIS_CANONICAL_DIGEST_COST_V1, SUPERSEDED_COST_REGISTRY_DIGEST_V1,
    SUPERSEDED_REGISTRY_DIGESTS, StaleBasisReason, check_basis_freshness, check_compatibility,
    decode_canonical_binary, encode_canonical_binary, hydration_contract_basis,
    is_hydration_contract_basis, negotiate_basis, negotiate_basis_with_superseded,
    reference_contract_basis, refuse_stale_anchor, registered_operation,
    superseded_registry_digests, validate_contract_basis,
};
pub use decision_card_v1::{
    DECISION_CARD_CANONICAL_DOMAIN, DECISION_CARD_FORMAT_VERSION, DECISION_CARD_V1_SCHEMA,
    DECISION_CARD_WIRE_MAGIC, DecisionAlternativeV1, DecisionCardError, DecisionCardGuidance,
    DecisionCardV1, DecisionTimestampV1, EvidenceAnchorRecordV1, MAX_DECISION_ALTERNATIVES,
    MAX_DECISION_CARD_WIRE_BYTES, MAX_DECISION_EVIDENCE_IDS, MAX_DECISION_LABEL_LEN,
    MAX_DECISION_REASON_LEN, MAX_HARD_CONSTRAINTS, MAX_REJECTION_REASONS_PER_ALT,
};
pub use delta::{
    DeltaPriority, MAX_DELTA_ID_BYTES, MAX_DELTA_ITEM_BYTES, MAX_DELTA_LIST_ITEMS,
    MAX_MEANINGFUL_DELTA_WIRE_BYTES, MEANINGFUL_DELTA_FORMAT_VERSION, MEANINGFUL_DELTA_WIRE_MAGIC,
    MeaningfulDelta, MeaningfulDeltaClass, MeaningfulDeltaCodecError, SilenceCertificate,
};
pub use digest::{ContentDigest, DigestAlgorithm, Sha256Hasher, sha256};
pub use durable::{
    CANONICAL_DURABLE_MAGIC, CANONICAL_DURABLE_VERSION_1, ChecksumPlacement, ChecksumScope,
    DEFAULT_MAX_PAYLOAD_LEN, DurableError, DurableFormat, DurableFormatBuilder, DurableFrame,
    DurableHeader, Endianness, LengthWidth, VersionWidth,
};
pub use effect::{
    EFFECT_INTENT_SCHEMA, EFFECT_RECONCILIATION_SCHEMA, EffectCancellationRecord, EffectIntent,
    EffectJournal, EffectJournalTransition, EffectReconciliationRecord, EffectRecordVersion,
    EffectSchemaError, EffectState, IndeterminateEffectReason, MAX_DETAIL_LEN,
    MAX_EFFECT_CLASS_LEN, MAX_ERROR_CODE_LEN, MAX_TERMINAL_PREDICATE_LEN, Obligation,
    ObligationState, OperationReceipt, PREPARED_EFFECT_SCHEMA, PROVIDER_FAILURE_RECEIPT_SCHEMA,
    PROVIDER_OBSERVATION_RECEIPT_SCHEMA, PreparedEffect, PreparedOperation, ProviderFailureLookup,
    ProviderFailureReceipt, ProviderObservationReceipt, ProviderReceiptLookup,
    ReconciliationOutcome,
};
pub use event::{
    DecisionPath, EVENT_HYPOTHESIS_MAGIC, EVENT_HYPOTHESIS_SCHEMA, EVENT_HYPOTHESIS_VERSION_1,
    EVIDENCE_GRAPH_MAGIC, EVIDENCE_GRAPH_SCHEMA, EVIDENCE_GRAPH_VERSION_1, EventDecodeError,
    EventEvidence, EventHypothesis, EventKind, EventRevision, EventState, EventTransitionParams,
    EvidenceEdgeRelation, EvidenceGraph, EvidenceNode, EvidenceNodeKind, MAX_ABSTENTION_REASON_LEN,
    MAX_EDGES_COUNT, MAX_EVENT_ID_LEN, MAX_EVIDENCE_COUNT, MAX_FAILURE_DOMAIN_LEN,
    MAX_GRAPH_ID_LEN, MAX_MODEL_RECEIPTS_COUNT, MAX_NODE_LABEL_LEN, MAX_NODES_COUNT,
    MAX_TRACK_ID_LEN, MAX_TRACKS_COUNT, MAX_ZONE_ID_LEN, MAX_ZONES_COUNT, ProbabilityInterval,
    SensorTamperStatus, evidence_class_as_str, evidence_class_from_u8, evidence_class_to_u8,
    parse_evidence_class,
};
pub use event_store::*;
pub use evidence::state_root as reference_state_root;
pub use evidence::{
    ClockBasis, CoverageContinuity, CoverageStopReason, CoverageWitness, EvidenceDelta,
    EvidenceDeltaBatch, LedgerAnchor, LedgerAppendGuard, LedgerSnapshot, LedgerSnapshotRetention,
    ObjectRevision, PreparedLedgerAppend, ReferenceLedger, ResumeLedgerAppendError, SensorCapsule,
    SensorSourceBytesSpec,
};
pub use evidence_bundle::{
    EVIDENCE_BUNDLE_FORMAT_VERSION, EVIDENCE_BUNDLE_WIRE_MAGIC, EvidenceBundleEnvironmentV1,
    EvidenceBundleError, EvidenceBundleObjectV1, EvidenceBundleReplayV1,
    EvidenceBundleRetentionStateV1, EvidenceBundleV1, MAX_EVIDENCE_BUNDLE_COMMAND_ARGS,
    MAX_EVIDENCE_BUNDLE_ID_BYTES, MAX_EVIDENCE_BUNDLE_OBJECTS, MAX_EVIDENCE_BUNDLE_ROLE_BYTES,
    MAX_EVIDENCE_BUNDLE_URI_BYTES, MAX_EVIDENCE_BUNDLE_WIRE_BYTES,
};
pub use graph_witness::{
    GRAPH_WITNESS_FORMAT_VERSION, GRAPH_WITNESS_WIRE_MAGIC, GraphAlgorithmWitness,
    GraphAlgorithmWitnessParams, GraphWitnessCodecError, MAX_GRAPH_WITNESS_COUNTER_NAME_LEN,
    MAX_GRAPH_WITNESS_COUNTERS, MAX_GRAPH_WITNESS_WIRE_BYTES,
};
pub use hydration::{
    AlternateSystem, AudioFeaturesArtifact, BoundingBox, CropArtifact, DecisionArtifactKind,
    GraphNeighborhoodArtifact, H0_CONTENT, H0_LEVEL_ID, H0_LEVEL_NAME, H0_SCHEMA,
    H0_SEMANTIC_OWNER, H0Identity, H0IdentityParams, H1_CONTENT, H1_LEVEL_ID, H1_LEVEL_NAME,
    H1_OWNER, H1_SCHEMA, H1CellContext, H1ContentSpec, H1SemanticSynopsis, H1SynopsisParams,
    H2_CONTENT, H2_LEVEL_ID, H2_LEVEL_NAME, H2_OWNER, H2_SCHEMA, H2DecisionArtifact,
    H2DecisionArtifactParams, H2PrivacyClass, H4_CONTENT, H4_LEVEL_ID, H4_LEVEL_NAME, H4_OWNER,
    H4_SCHEMA, H4LaboratoryExpansion, H4LaboratoryExpansionParams, HYDRATION_VIEW_ID,
    HandleAvailability, HydrationArtifact, HydrationError, HydrationLevel, HydrationPurpose,
    HydrationReceipt, HydrationReceiptSpec, HydrationRequest, HydrationRequestSpec,
    HydrationResponse, IntermediateArtifact, KeyframeArtifact, LaboratoryAccess,
    LaboratoryArtifact, LaboratoryQuarantine, MAX_H1_CAPABILITIES, MAX_H1_CONTRADICTIONS,
    MAX_H1_FACTS, MAX_H1_KNOWLEDGE_STATES, MAX_H1_OMISSIONS, MAX_H1_PROVENANCE_CLASSES,
    MAX_H2_RETAINED_PROVENANCE_ROOTS, MAX_H4_ALTERNATE_SYSTEMS, MAX_H4_IDENTIFIER_LEN,
    MAX_H4_INTERMEDIATES, MAX_H4_METADATA_LEN, MAX_H4_ORACLE_COMPARISONS, MAX_H4_PROOF_ROOTS,
    OracleComparison, RedactedRegion, RedactionTransform, ReplayBundleRef, RetainedProvenance,
    SEMANTIC_HYDRATION_OWNER, SemanticHandle, SemanticHandleSpec, SynopsisClassification,
    SynopsisQuality, TrajectoryArtifact, TrajectoryWaypoint, is_valid_h0_screened_field,
};
pub use identity::{
    AdapterCapabilities, AdapterIdentity, AdapterKind, CredentialMethod, DeviceCapabilities,
    DeviceClass, DeviceIdentity, IsolationMode, MediaKind, SourceIdentity, SourceKind,
    StandardsComplianceError,
};
pub use ids::{
    AdapterEpoch, AdapterGeneration, AdapterId, AffordanceId, AppGeneration, ApplicationGeneration,
    BatchId, CalibrationGeneration, CapsuleId, CaseId, ContextPackId, DeviceGeneration, DeviceId,
    EpisodeId, Epoch, EventId, FindingId, FirmwareGeneration, Generation, GraphGeneration,
    HandoffId, HypothesisId, IdempotencyKey, IdentityLifecycleState, LedgerEpoch, MissionId,
    ModelGeneration, ObjectId, ObligationId, OntologyGeneration, OperationId, PlanId, PolicyEpoch,
    PolicyGeneration, PolicyId, PrincipalId, PrivacyEpoch, PrivacyGeneration, PropertyId,
    SchemaEpoch, SchemaId, SearchGeneration, SensorId, SessionId, SourceId, StreamGeneration,
    StreamId, TombstoneId, TombstoneReason, TombstoneRecord, TombstoneRegistry, TrackId,
    WorkspaceId, validate_id,
};
pub use model_execution_receipt::{
    MAX_MODEL_RECEIPT_FEATURES, MAX_MODEL_RECEIPT_INPUT_ROOTS, MAX_MODEL_RECEIPT_JOB_ID_BYTES,
    MAX_MODEL_RECEIPT_LONG_STR_BYTES, MAX_MODEL_RECEIPT_MEDIUM_STR_BYTES,
    MAX_MODEL_RECEIPT_SHADOW_METRICS, MAX_MODEL_RECEIPT_SHORT_STR_BYTES,
    MAX_MODEL_RECEIPT_WIRE_BYTES, MODEL_EXECUTION_RECEIPT_FORMAT_VERSION,
    MODEL_EXECUTION_RECEIPT_WIRE_MAGIC, ModelBackendDescriptorV1, ModelBatchDescriptorV1,
    ModelExecutionOutcomeV1, ModelExecutionReceiptError, ModelExecutionReceiptV1,
    ModelReceiptDigest, ModelResourceCountersV1, ModelShadowComparisonV1,
};
pub use model_package_manifest::{
    MAX_MODEL_PACKAGE_128_BYTES, MAX_MODEL_PACKAGE_256_BYTES, MAX_MODEL_PACKAGE_512_BYTES,
    MAX_MODEL_PACKAGE_ARTIFACT_DIGESTS, MAX_MODEL_PACKAGE_ID_BYTES, MAX_MODEL_PACKAGE_IO_NAMES,
    MAX_MODEL_PACKAGE_LAYOUT_BYTES, MAX_MODEL_PACKAGE_LIMITATION_BYTES,
    MAX_MODEL_PACKAGE_LIMITATIONS, MAX_MODEL_PACKAGE_OPERATORS, MAX_MODEL_PACKAGE_QUANT_KEYS,
    MAX_MODEL_PACKAGE_RESTRICTIONS, MAX_MODEL_PACKAGE_TENSOR_RANK, MAX_MODEL_PACKAGE_TENSORS,
    MAX_MODEL_PACKAGE_WIRE_BYTES, MODEL_PACKAGE_MANIFEST_FORMAT_VERSION,
    MODEL_PACKAGE_MANIFEST_WIRE_MAGIC, ModelPackageGraphV1, ModelPackageLicenseV1,
    ModelPackageManifestError, ModelPackageManifestV1, ModelPackageNumericPolicyV1,
    ModelPackageOperatorRegistryV1, ModelPackageQualificationV1, ModelPackageResourceEnvelopeV1,
    ModelPackageSourceV1, ModelPackageTensorV1, ModelQuantizationParamV1, ModelTensorDtypeV1,
};
pub use negative_evidence::*;

pub use outcome::{
    ERR_AUTH_DENIED_001, ERR_COVERAGE_UNKNOWN_001, ERR_EFFECT_INDETERMINATE_001,
    ERR_OP_EXECUTION_FAILED_001, ERR_OP_ID_MALFORMED_001, ERR_OP_INDETERMINATE_001,
    ERR_OP_INVALID_OUTCOME_001, ERR_OP_NOT_OBSERVABLE_001, ERR_OP_PRECONDITION_FAILED_001,
    ERR_OP_RECONCILIATION_REQUIRED_001, ERR_OP_TIMEOUT_001, ERR_OP_UNAUTHORIZED_001,
    ERR_PRECONDITION_STALE_001, ErrorId, IndeterminateDetail, OperationError, OperationOutcome,
    RefusalDetail, RefusalReason, validate_error_id,
};

pub use adapter_compatibility_certificate::{
    ADAPTER_CERT_FORMAT_VERSION, ADAPTER_CERT_WIRE_MAGIC, AdapterCertValidFromV1,
    AdapterCertificateBuildParams, AdapterCompatibilityCertificateError,
    AdapterCompatibilityCertificateV1, AdapterCompatibilityStatusV1, AdapterCompatibilityTupleV1,
    MAX_ADAPTER_CERT_CAPABILITIES, MAX_ADAPTER_CERT_INVALIDATORS,
    MAX_ADAPTER_CERT_LIMITATION_BYTES, MAX_ADAPTER_CERT_LIMITATIONS, MAX_ADAPTER_CERT_SHORT_BYTES,
    MAX_ADAPTER_CERT_UNCERTAINTY_BYTES, MAX_ADAPTER_CERT_WIRE_BYTES, adapter_capability_names,
};
pub use projection::{
    BranchCondition, CompressionCompleteness, CompressionLossClass, CompressionStopReason,
    CompressionTransform, CompressionTransformKind, ContextItem, ControlEnvelope,
    CriticalPreservation, ExpansionHandle, ResourcePressure, ResourceState, SemanticContextPack,
    SemanticContextPackPublishParams, reference_token_count,
};
pub use release_build_receipt::{
    MAX_RELEASE_BUILD_RECEIPT_WIRE_BYTES, MAX_RELEASE_BUILD_STR_BYTES, ObservedBuildInputs,
    RELEASE_BUILD_RECEIPT_FORMAT_VERSION, RELEASE_BUILD_RECEIPT_WIRE_MAGIC,
    ReleaseBuildReceiptError, ReleaseBuildReceiptV1, ReleaseClaimBoundaryV1,
    RepositoryManifestLayerBindingV1,
};
pub use release_qualification_receipt::{
    MAX_RELEASE_RECEIPT_AGGREGATE_COUNT, MAX_RELEASE_RECEIPT_ARG_BYTES,
    MAX_RELEASE_RECEIPT_COMMAND_ARGS, MAX_RELEASE_RECEIPT_COMMANDS, MAX_RELEASE_RECEIPT_FEATURES,
    MAX_RELEASE_RECEIPT_SHORT_BYTES, MAX_RELEASE_RECEIPT_UNCERTAINTY_BYTES,
    MAX_RELEASE_RECEIPT_WIRE_BYTES, RELEASE_RECEIPT_FORMAT_VERSION, RELEASE_RECEIPT_WIRE_MAGIC,
    ReleaseCommandStatusV1, ReleaseQualificationAggregateV1,
    ReleaseQualificationAggregationBasisV1, ReleaseQualificationCommandV1,
    ReleaseQualificationReceiptError, ReleaseQualificationReceiptV1, ReleaseQualificationStatusV1,
    ReleaseQualificationTimestampV1, aggregate_release_qualification_receipts,
};
pub use release_stage_verification::{
    MAX_RELEASE_STAGE_FILES, MAX_RELEASE_STAGE_PATH_BYTES, MAX_RELEASE_STAGE_TARGET_BYTES,
    MAX_RELEASE_STAGE_VERIFICATION_WIRE_BYTES, MAX_RELEASE_STAGE_VERSION_BYTES,
    RELEASE_STAGE_VERIFICATION_FORMAT_VERSION, RELEASE_STAGE_VERIFICATION_WIRE_MAGIC,
    ReleaseStageFileV1, ReleaseStageVerificationError, ReleaseStageVerificationV1,
    is_atomic_temp_name,
};
pub use source_manifest::{
    EMPTY_FILE_SHA256_HEX, MAX_SOURCE_MANIFEST_FILES, MAX_SOURCE_MANIFEST_PATH_BYTES,
    MAX_SOURCE_MANIFEST_VERSION_BYTES, MAX_SOURCE_MANIFEST_WIRE_BYTES,
    SOURCE_MANIFEST_FORMAT_VERSION, SOURCE_MANIFEST_WIRE_MAGIC, SourceManifestError,
    SourceManifestFileV1, SourceManifestV1,
};
pub use semantic_observer::{
    BoundAnswer, BoundQuestion, BoundingBox2dPpm, CALIBRATION_KEY_LEN, CALIBRATION_KEY_PREFIX,
    ERR_NET_STALE_GENERATION_001, ERR_OBSERVER_LEASE_EXPIRED_001, HeightProjectionModel,
    HypothesisTargetProjection, LetterboxTransform, MAX_BOXES_PER_ANSWER, MAX_CHOICE_OPTIONS,
    MAX_HEATMAP_CELLS, MAX_HEATMAP_DIM, MAX_NUMBER_RAW_TEXT_BYTES,
    MAX_OBSERVER_LINEAGE_FIELD_BYTES, MAX_QUESTIONS_PER_CONTRACT, MAX_SCORE_LEVELS,
    MAX_SHORT_WINDOW_SECS, MAX_TEXT_FIELD_BYTES, MIN_CHOICE_OPTIONS, MIN_HEATMAP_DIM,
    MIN_SCORE_LEVELS, MIN_SHORT_WINDOW_SECS, OBSERVER_BEAT_RECEIPT_DOMAIN, OBSERVER_PPM_SCALE,
    OBSERVER_QUESTION_CONTRACT_DOMAIN, ObserverAnswerValue, ObserverBeatReceipt,
    ObserverContractError, ObserverExecutionTier, ObserverLineage, ObserverMonetaryBudget,
    ObserverPlaneLocks, ObserverResetReason, ProviderRetentionClass, QuantizedHeatmap2d,
    QuestionContract, QuestionSpec, RateCard, SpatialClampAudit, TemporalSupportClass,
    VerifierIndependenceClass, cell_u16_to_ppm, compute_observation_lag_ns, float_prob_to_ppm,
    is_unpinned_model_alias, is_valid_calibration_key,
};
pub use text_sanitize::{
    ERR_OBSERVER_BIOMETRIC_001, ERR_OBSERVER_INJECTION_001, EndpointSecretReason,
    MAX_CONSECUTIVE_COMBINING_MARKS, MAX_ENDPOINT_PERCENT_DECODE_PASSES, MAX_ENDPOINT_URL_BYTES,
    MAX_NUMERIC_ASCII_BYTES, TextSanitizeError, TextSanitizeMode, is_combining_mark,
    is_forbidden_control_or_format, is_strict_numeric_ascii, reject_secret_in_endpoint,
    sanitize_text, screen_multi_field,
};
pub use time::{
    CaptureInterval, CaptureIntervalWithBasis, IntervalContainment, IntervalUnion,
    TemporalPrecedence, TimeIntervalError, TimestampNs,
};
pub use transfer_manifest::{
    MAX_TRANSFER_MANIFEST_CHILDREN, MAX_TRANSFER_MANIFEST_STR_BYTES,
    MAX_TRANSFER_MANIFEST_WIRE_BYTES, MIN_TRANSFER_MANIFEST_ID_BYTES,
    TRANSFER_MANIFEST_FORMAT_VERSION, TRANSFER_MANIFEST_WIRE_MAGIC, TransferManifestChildV1,
    TransferManifestError, TransferManifestV1,
};
pub use transfer_receipt::{
    MAX_TRANSFER_RECEIPT_128_BYTES, MAX_TRANSFER_RECEIPT_256_BYTES, MAX_TRANSFER_RECEIPT_512_BYTES,
    MAX_TRANSFER_RECEIPT_PATHS, MAX_TRANSFER_RECEIPT_TIMESTAMPS, MAX_TRANSFER_RECEIPT_WIRE_BYTES,
    TRANSFER_RECEIPT_FORMAT_VERSION, TRANSFER_RECEIPT_WIRE_MAGIC, TransferArchiveStateV1,
    TransferCountersV1, TransferPathStateEntryV1, TransferPathStateV1, TransferReceiptError,
    TransferReceiptStateV1, TransferReceiptV1, TransferReconciliationObligationV1,
    TransferRepairV1, TransferSemanticStateV1, TransferVerificationV1,
};

pub use sensor_capsule::{
    CapsuleDecodeError, ContinuityState, DecodeState, ExplicitOmission, IntegrityWitness,
    MAX_CAPSULE_ID_LEN, MAX_CODEC_LEN, MAX_CONTAINER_LEN, MAX_FIRMWARE_FINGERPRINT_LEN,
    MAX_POLICY_RULE_LEN, MAX_RETENTION_CLASS_LEN, MAX_STORAGE_HANDLE_LEN, MAX_STR_LEN,
    MAX_UNCERTAINTY_REASON_LEN, MediaDescriptor, OmissionReason, PrivacyDescriptor,
    PublicationDescriptor, PublicationState, RedactionState, SENSOR_CAPSULE_MAGIC,
    SENSOR_CAPSULE_METADATA_DOMAIN, SENSOR_CAPSULE_SCHEMA, SENSOR_CAPSULE_VERSION_1,
    SensorCapsuleV1, SourceCustody,
};

pub use acquisition::*;
pub use pricing::*;
pub use region::*;
pub use temporal_verifier::*;
pub use test_event::*;
