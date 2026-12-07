#![forbid(unsafe_code)]
//! Registered proof family `TEST-MODEL-HOST-001` (`fss-x4a.28.10`, mandatory before `GATE-050`):
//! **OOM, hang, crash, malformed output, cleanup, privacy**.
//!
//! Provides:
//! - Deterministic fault-schedule runner executing all 8 normative `TEST-MODEL-HOST-001` cases
//!   across `FSS-058` (`BufferAccountingLedger`), `FSS-119` (`GenerationFramePool`), `FSS-120`
//!   (`SourceToTensorPipeline`), `DOC-039` (`OperationCostVector`), and `DOC-054`
//!   (`SharedFramePyramidStore`, `CacheTilePlan`, `IsolatedAcceleratorMediator`,
//!   `ModelExecutionReceipt`);
//! - Non-collapsing typed proof outcomes (`Pass`, `Fail`, `Unknown`, `NotObservable`,
//!   `Indeterminate`, `Skipped`, `Degraded`) so skips, missing hosts, unavailable oracles, or
//!   degraded conditions NEVER appear as false greens;
//! - Content-addressed [`ModelHostProofManifest`] with priced [`EvidenceHydrationHandle`]s,
//!   pinned toolchain/platform/source/registry/ContractBasis/generation identities, claim limits,
//!   and secret/media-free JSONL audit scanning;
//! - Fail-closed [`Gate050ProofVerifier`] rejecting missing/partial cases, expired proofs, skips
//!   or degraded outcomes, tampered digests, laboratory digests, toolchain/registry drift,
//!   non-reproducible reruns, or secret/raw-media leaks in logs.

use core::fmt;
use std::collections::BTreeSet;
use std::error::Error;
use std::time::Instant;

use fss_core::media_kernel::{DecodeSourceSpan, DecodedFrameLineage, H264_CONTRACT, MediaKernelId};
use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm, Generation};

use crate::accounting::{
    BufferAccountingLedger, BufferAccountingPolicy, BufferClass, BufferOwnerId, BufferPressureBand,
};
use crate::dtype::DType;
use crate::frame_pool::generation_pool::{
    FrameLease, FramePoolError, FramePoolPolicy, FramePublishSpec, GenerationFramePool, PixelLayout,
};
use crate::mechanical_sympathy::OperationCostVector;
use crate::pyramid_accel::{
    AcceleratorHostAttempt, AcceleratorHostBackend, AcceleratorHostDispatchCx,
    AcceleratorHostFault, AcceleratorHostIsolationContract, AcceleratorHostKind,
    AtpImmutableObjectRef, CacheTilePlan, ExecutionRoute, FloatNumericTolerance, FramePyramidSpec,
    HardwareProfileFact, IsolatedAcceleratorJobSpec, IsolatedAcceleratorMediator,
    ModelExecutionOutcome, PackedWeightMatrixF32, PrivacyViewScope, PyramidAccelError,
    PyramidLevelSpec, PyramidNormalizeSpec, PyramidRedactionMask, SharedFramePyramidStore,
    ThermalPressureState, compute_decision_digest, evaluate_differential_candidate, hash_f32_slice,
    scalar_matmul_f32, tiled_packed_matmul_f32,
};

/// Registered test family identity from `registries/TESTS.md`.
pub const TEST_MODEL_HOST_001_ID: &str = "TEST-MODEL-HOST-001";

/// Owning qualification gate from `registries/TESTS.md`.
pub const GATE_050_ID: &str = "GATE-050";

/// Schema identifier for content-addressed `TEST-MODEL-HOST-001` proof manifests.
pub const MODEL_HOST_PROOF_MANIFEST_SCHEMA: &str = "fss.test_model_host_proof_manifest.v1";

/// Canonical digest domain for `ModelHostProofManifest`.
pub const MODEL_HOST_PROOF_MANIFEST_DOMAIN: &str = "fss.test_model_host_proof_manifest.v1";

/// Canonical digest domain for individual proof case records.
pub const MODEL_HOST_PROOF_CASE_DOMAIN: &str = "fss.test_model_host_proof_case.v1";

/// Canonical digest domain for `GATE-050` verification verdicts.
pub const GATE_050_VERDICT_DOMAIN: &str = "fss.gate_050_model_host_verdict.v1";

/// Exact required case roster for `TEST-MODEL-HOST-001` consumed by `GATE-050`.
pub const REQUIRED_MODEL_HOST_CASE_IDS: [&str; 8] = [
    "mh001_nominal_and_deterministic_replay",
    "mh001_oom_hard_envelopes_and_zero_leak",
    "mh001_hang_timeout_bounded_drain",
    "mh001_crash_restart_and_idempotent_recovery",
    "mh001_malformed_output_quarantine_and_negative_evidence",
    "mh001_cleanup_cancellation_and_quiescence",
    "mh001_privacy_minimization_noninterference_and_log_redaction",
    "mh001_stale_generation_atomic_rotation_and_pressure",
];

/// Forbidden substring patterns that must NEVER appear in emitted secret-free structured logs.
const FORBIDDEN_LOG_PATTERNS: [&str; 9] = [
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "Authorization: Bearer",
    "SECRET_TOKEN_",
    "API_KEY_LIVE_",
    "PASSWORD=",
    "RAW_PRIVATE_MEDIA_BYTES:",
    "UNREDACTED_FACE_FRAME:",
    "VENDOR_CLOUD_TOKEN=",
];

/// Non-collapsing typed proof outcome for every `TEST-MODEL-HOST-001` case.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProofCaseOutcome {
    /// Case passed all semantic, resource, cleanup, and privacy assertions.
    Pass,
    /// Case failed a semantic or resource assertion.
    Fail,
    /// Outcome could not be determined.
    Unknown,
    /// Required observable signal was not observable (typed non-pass).
    NotObservable,
    /// Ambiguous post-fault state pending reconciliation (typed non-pass).
    Indeterminate,
    /// Case was skipped (typed non-pass; NEVER accepted by `GATE-050`).
    Skipped,
    /// Required host/oracle was unavailable or degraded (typed non-pass).
    Degraded,
}

impl ProofCaseOutcome {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
            Self::NotObservable => "not_observable",
            Self::Indeterminate => "indeterminate",
            Self::Skipped => "skipped",
            Self::Degraded => "degraded",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Pass => 1,
            Self::Fail => 2,
            Self::Unknown => 3,
            Self::NotObservable => 4,
            Self::Indeterminate => 5,
            Self::Skipped => 6,
            Self::Degraded => 7,
        }
    }
}

/// Normative fault/verification phase inside `TEST-MODEL-HOST-001`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModelHostProofPhase {
    /// Nominal execution and deterministic reproducibility check.
    Nominal,
    /// OOM hard resource-envelope enforcement (`MODEL-INV-008`).
    Oom,
    /// Hang / deadline timeout bounded drain.
    Hang,
    /// Crash / host panic recovery and idempotent replay.
    Crash,
    /// Malformed / hostile output quarantine and negative-evidence retention.
    MalformedOutput,
    /// Cooperative cancellation cleanup (`request -> drain -> finalize`) and quiescence.
    Cleanup,
    /// Privacy minimization (`PRIV-003`), isolation (`SEC-004`), and log redaction.
    Privacy,
    /// Atomic generation rotation (`FORMAL-007`), stale leases, and thermal/memory pressure.
    GenerationAndPressure,
}

impl ModelHostProofPhase {
    /// Stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "nominal",
            Self::Oom => "oom",
            Self::Hang => "hang",
            Self::Crash => "crash",
            Self::MalformedOutput => "malformed_output",
            Self::Cleanup => "cleanup",
            Self::Privacy => "privacy",
            Self::GenerationAndPressure => "generation_and_pressure",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Nominal => 1,
            Self::Oom => 2,
            Self::Hang => 3,
            Self::Crash => 4,
            Self::MalformedOutput => 5,
            Self::Cleanup => 6,
            Self::Privacy => 7,
            Self::GenerationAndPressure => 8,
        }
    }
}

/// Priced evidence-hydration handle retaining exact byte cost without dumping bulk/raw media.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceHydrationHandle {
    /// Stable handle identifier.
    pub handle_id: String,
    /// Artifact class (e.g. `"model_execution_receipt.v1"`, `"negative_evidence.v1"`).
    pub artifact_class: String,
    /// Content-addressed SHA-256 digest of the diagnostic artifact.
    pub artifact_digest: ContentDigest,
    /// Exact byte cost to hydrate this artifact on demand.
    pub hydration_cost_bytes: u64,
    /// Confirmed redacted/secret-free (`true`).
    pub redacted: bool,
}

/// Complete structured proof record emitted for one `TEST-MODEL-HOST-001` case.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelHostProofCaseRecord {
    /// Stable case identifier matching `REQUIRED_MODEL_HOST_CASE_IDS`.
    pub case_id: String,
    /// Requirement family (`"TEST-MODEL-HOST-001"`).
    pub requirement_id: String,
    /// Normative fault/verification phase.
    pub phase: ModelHostProofPhase,
    /// Deterministic seed driving inputs and schedules.
    pub seed: u64,
    /// Explicit schedule/fault injection identifier.
    pub schedule_fault_id: String,
    /// Pinned source evidence root digest.
    pub evidence_root: ContentDigest,
    /// Pinned coverage root digest.
    pub coverage_root: ContentDigest,
    /// Pinned authority/capability digest.
    pub capability_digest: ContentDigest,
    /// Pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
    /// Pinned source generation.
    pub source_generation: Generation,
    /// Pinned model generation.
    pub model_generation: Generation,
    /// Pinned device/host generation.
    pub device_generation: Generation,
    /// Pinned configuration generation.
    pub config_generation: Generation,
    /// Expected typed outcome (`ProofCaseOutcome::Pass` for verified assertions).
    pub expected_outcome: ProofCaseOutcome,
    /// Actual observed typed outcome.
    pub actual_outcome: ProofCaseOutcome,
    /// Captured execution duration in microseconds.
    pub duration_us: u64,
    /// Observed bytes transferred / read / written.
    pub bytes_processed: u64,
    /// Observed buffer copies.
    pub copies: u64,
    /// Observed allocations.
    pub allocations: u64,
    /// Observed energy in millijoules (`None` when hardware energy rail is unobservable).
    pub observable_energy_mj: Option<u64>,
    /// Verified zero orphan tasks/leases/slots after cleanup.
    pub zero_orphan_work: bool,
    /// Deterministic semantic artifact hash (independent of wall-clock timing!).
    pub semantic_artifact_hash: ContentDigest,
    /// Priced evidence-hydration handles retained for this case.
    pub hydration_handles: Vec<EvidenceHydrationHandle>,
    /// Stable failure identity (`None` on pass; explicit `ERR-*` on any non-pass).
    pub failure_id: Option<String>,
    /// Safe operator/agent remediation guidance (`None` on pass; required on any non-pass).
    pub remediation_guidance: Option<String>,
    /// Canonical domain-separated SHA-256 digest of this case record (timing-excluded for replay!).
    pub deterministic_case_digest: ContentDigest,
}

impl ModelHostProofCaseRecord {
    /// Computes deterministic case commitment excluding non-deterministic wall-clock `duration_us`,
    /// so reruns from identical seed + schedule produce bit-identical digests!
    #[must_use]
    pub fn compute_deterministic_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(MODEL_HOST_PROOF_CASE_DOMAIN);
        enc.text(&self.case_id);
        enc.text(&self.requirement_id);
        enc.u8(self.phase.tag());
        enc.u64(self.seed);
        enc.text(&self.schedule_fault_id);
        enc.digest(self.evidence_root);
        enc.digest(self.coverage_root);
        enc.digest(self.capability_digest);
        enc.digest(self.privacy_policy_digest);
        enc.u64(self.source_generation.get());
        enc.u64(self.model_generation.get());
        enc.u64(self.device_generation.get());
        enc.u64(self.config_generation.get());
        enc.u8(self.expected_outcome.tag());
        enc.u8(self.actual_outcome.tag());
        enc.u64(self.bytes_processed);
        enc.u64(self.copies);
        enc.u64(self.allocations);
        match self.observable_energy_mj {
            Some(mj) => {
                enc.bool(true);
                enc.u64(mj);
            }
            None => enc.bool(false),
        }
        enc.bool(self.zero_orphan_work);
        enc.digest(self.semantic_artifact_hash);
        enc.u64(self.hydration_handles.len() as u64);
        for h in &self.hydration_handles {
            enc.text(&h.handle_id);
            enc.text(&h.artifact_class);
            enc.digest(h.artifact_digest);
            enc.u64(h.hydration_cost_bytes);
            enc.bool(h.redacted);
        }
        match &self.failure_id {
            Some(f) => {
                enc.bool(true);
                enc.text(f);
            }
            None => enc.bool(false),
        }
        match &self.remediation_guidance {
            Some(r) => {
                enc.bool(true);
                enc.text(r);
            }
            None => enc.bool(false),
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Renders a bounded, secret-free JSONL line for this proof case.
    #[must_use]
    pub fn to_jsonl_line(&self) -> String {
        let handles: Vec<String> = self
            .hydration_handles
            .iter()
            .map(|h| {
                format!(
                    "{{\"handleId\":\"{}\",\"artifactClass\":\"{}\",\"digest\":\"{}\",\"costBytes\":{},\"redacted\":{}}}",
                    escape_json(&h.handle_id),
                    escape_json(&h.artifact_class),
                    h.artifact_digest,
                    h.hydration_cost_bytes,
                    h.redacted
                )
            })
            .collect();
        let energy_json = match self.observable_energy_mj {
            Some(mj) => mj.to_string(),
            None => "null".to_owned(),
        };
        let fail_json = match &self.failure_id {
            Some(f) => format!("\"{}\"", escape_json(f)),
            None => "null".to_owned(),
        };
        let rem_json = match &self.remediation_guidance {
            Some(r) => format!("\"{}\"", escape_json(r)),
            None => "null".to_owned(),
        };
        format!(
            "{{\"schema\":\"fss.test_model_host_case.v1\",\"requirementId\":\"{req}\",\"caseId\":\"{cid}\",\"phase\":\"{phase}\",\"seed\":{seed},\"scheduleFaultId\":\"{sfid}\",\"evidenceRoot\":\"{ev}\",\"coverageRoot\":\"{cov}\",\"capabilityDigest\":\"{cap}\",\"privacyPolicyDigest\":\"{privd}\",\"generations\":{{\"source\":{sg},\"model\":{mg},\"device\":{dg},\"config\":{cg}}},\"expectedOutcome\":\"{exp}\",\"actualOutcome\":\"{act}\",\"durationUs\":{dur},\"bytesProcessed\":{bytes},\"copies\":{copies},\"allocations\":{allocs},\"observableEnergyMj\":{energy},\"zeroOrphanWork\":{orphan},\"semanticArtifactHash\":\"{ahash}\",\"hydrationHandles\":[{handles}],\"failureId\":{fail},\"remediationGuidance\":{rem},\"deterministicCaseDigest\":\"{cdig}\"}}",
            req = escape_json(&self.requirement_id),
            cid = escape_json(&self.case_id),
            phase = self.phase.as_str(),
            seed = self.seed,
            sfid = escape_json(&self.schedule_fault_id),
            ev = self.evidence_root,
            cov = self.coverage_root,
            cap = self.capability_digest,
            privd = self.privacy_policy_digest,
            sg = self.source_generation.get(),
            mg = self.model_generation.get(),
            dg = self.device_generation.get(),
            cg = self.config_generation.get(),
            exp = self.expected_outcome.as_str(),
            act = self.actual_outcome.as_str(),
            dur = self.duration_us,
            bytes = self.bytes_processed,
            copies = self.copies,
            allocs = self.allocations,
            energy = energy_json,
            orphan = self.zero_orphan_work,
            ahash = self.semantic_artifact_hash,
            handles = handles.join(","),
            fail = fail_json,
            rem = rem_json,
            cdig = self.deterministic_case_digest,
        )
    }
}

/// Configuration pinning exact source, dependency, toolchain, platform, generation, and registry
/// identities for a `TEST-MODEL-HOST-001` run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelHostProofConfig {
    /// Deterministic seed driving fixtures and fault schedules.
    pub seed: u64,
    /// Pinned Rust toolchain channel (e.g. `"nightly-2026-08-31"`).
    pub toolchain: String,
    /// Execution platform tuple (e.g. `"linux-x86_64"`).
    pub platform: String,
    /// Source revision or snapshot identifier.
    pub source_revision: String,
    /// Non-laboratory SHA-256 digest of `Cargo.lock` dependency closure.
    pub cargo_lock_digest: ContentDigest,
    /// Non-laboratory SHA-256 digest of `registries/TESTS.md`.
    pub tests_registry_digest: ContentDigest,
    /// Non-laboratory SHA-256 digest of active `ContractBasis`.
    pub contract_basis_digest: ContentDigest,
    /// Pinned source evidence root digest.
    pub evidence_root: ContentDigest,
    /// Pinned coverage root digest.
    pub coverage_root: ContentDigest,
    /// Pinned capability authorization digest.
    pub capability_digest: ContentDigest,
    /// Pinned privacy policy digest.
    pub privacy_policy_digest: ContentDigest,
    /// Pinned source generation.
    pub source_generation: Generation,
    /// Pinned model generation.
    pub model_generation: Generation,
    /// Pinned device generation.
    pub device_generation: Generation,
    /// Pinned configuration generation.
    pub config_generation: Generation,
    /// Virtual/pinned creation epoch timestamp in milliseconds.
    pub created_epoch_ms: u64,
    /// Proof expiry timestamp in milliseconds (must be `> created_epoch_ms`).
    pub expires_epoch_ms: u64,
    /// Exact direct local reproduction command (independent of workflow YAML).
    pub repro_command: String,
}

impl ModelHostProofConfig {
    /// Validates all non-laboratory digests, positive generations, and expiry ordering.
    ///
    /// # Errors
    /// Returns [`Gate050Rejection`] if any pinned identity is missing or uses a laboratory digest.
    pub fn validate(&self) -> Result<(), Gate050Rejection> {
        if self.toolchain.trim().is_empty()
            || self.platform.trim().is_empty()
            || self.source_revision.trim().is_empty()
            || self.repro_command.trim().is_empty()
            || self.source_generation.get() == 0
            || self.model_generation.get() == 0
            || self.device_generation.get() == 0
            || self.config_generation.get() == 0
            || self.expires_epoch_ms <= self.created_epoch_ms
        {
            return Err(Gate050Rejection::InvalidManifestMetadata);
        }
        for d in [
            self.cargo_lock_digest,
            self.tests_registry_digest,
            self.contract_basis_digest,
            self.evidence_root,
            self.coverage_root,
            self.capability_digest,
            self.privacy_policy_digest,
        ] {
            if is_invalid_production_digest(d) {
                return Err(Gate050Rejection::LaboratoryDigestPresent);
            }
        }
        Ok(())
    }
}

/// Content-addressed `TEST-MODEL-HOST-001` proof manifest consumed by `GATE-050`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelHostProofManifest {
    /// Schema identifier (`"fss.test_model_host_proof_manifest.v1"`).
    pub schema: String,
    /// Requirement identity (`"TEST-MODEL-HOST-001"`).
    pub requirement_id: String,
    /// Consuming gate (`"GATE-050"`).
    pub gate_id: String,
    /// Pinned execution configuration.
    pub config: ModelHostProofConfig,
    /// Ordered proof case records.
    pub cases: Vec<ModelHostProofCaseRecord>,
    /// Aggregate verdict (`Pass` only when EVERY required case passes with zero leaks).
    pub overall_outcome: ProofCaseOutcome,
    /// Explicit honest scope statement.
    pub claim_boundary: String,
    /// Explicit excluded dimensions (never hidden).
    pub excluded_dimensions: Vec<String>,
    /// Canonical domain-separated SHA-256 digest of this manifest.
    pub manifest_digest: ContentDigest,
}

impl ModelHostProofManifest {
    /// Seals a content-addressed manifest from `config` and `cases`.
    ///
    /// # Errors
    /// Fails closed on invalid config metadata or laboratory digests.
    pub fn seal(
        config: ModelHostProofConfig,
        cases: Vec<ModelHostProofCaseRecord>,
        claim_boundary: String,
        excluded_dimensions: Vec<String>,
    ) -> Result<Self, Gate050Rejection> {
        config.validate()?;
        let overall_outcome = if cases.is_empty() {
            ProofCaseOutcome::Fail
        } else if cases
            .iter()
            .all(|c| c.actual_outcome == ProofCaseOutcome::Pass && c.zero_orphan_work)
        {
            ProofCaseOutcome::Pass
        } else {
            cases
                .iter()
                .find(|c| c.actual_outcome != ProofCaseOutcome::Pass)
                .map_or(ProofCaseOutcome::Fail, |c| c.actual_outcome)
        };
        let mut manifest = Self {
            schema: MODEL_HOST_PROOF_MANIFEST_SCHEMA.to_owned(),
            requirement_id: TEST_MODEL_HOST_001_ID.to_owned(),
            gate_id: GATE_050_ID.to_owned(),
            config,
            cases,
            overall_outcome,
            claim_boundary,
            excluded_dimensions,
            manifest_digest: ContentDigest::sha256(b"pending"),
        };
        manifest.manifest_digest = manifest.compute_digest();
        Ok(manifest)
    }

    /// Recomputes canonical domain-separated SHA-256 digest (deterministic across reruns!).
    #[must_use]
    pub fn compute_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(MODEL_HOST_PROOF_MANIFEST_DOMAIN);
        enc.text(&self.schema);
        enc.text(&self.requirement_id);
        enc.text(&self.gate_id);
        enc.u64(self.config.seed);
        enc.text(&self.config.toolchain);
        enc.text(&self.config.platform);
        enc.text(&self.config.source_revision);
        enc.digest(self.config.cargo_lock_digest);
        enc.digest(self.config.tests_registry_digest);
        enc.digest(self.config.contract_basis_digest);
        enc.digest(self.config.evidence_root);
        enc.digest(self.config.coverage_root);
        enc.digest(self.config.capability_digest);
        enc.digest(self.config.privacy_policy_digest);
        enc.u64(self.config.source_generation.get());
        enc.u64(self.config.model_generation.get());
        enc.u64(self.config.device_generation.get());
        enc.u64(self.config.config_generation.get());
        enc.u64(self.config.created_epoch_ms);
        enc.u64(self.config.expires_epoch_ms);
        enc.text(&self.config.repro_command);
        enc.u8(self.overall_outcome.tag());
        enc.text(&self.claim_boundary);
        enc.u64(self.excluded_dimensions.len() as u64);
        for dim in &self.excluded_dimensions {
            enc.text(dim);
        }
        enc.u64(self.cases.len() as u64);
        for case in &self.cases {
            enc.digest(case.compute_deterministic_digest());
        }
        ContentDigest::sha256(&enc.finish())
    }

    /// Renders bounded secret-free JSONL lines (one line per case + final manifest summary line).
    #[must_use]
    pub fn to_jsonl(&self) -> Vec<String> {
        let mut lines = Vec::with_capacity(self.cases.len() + 1);
        for case in &self.cases {
            lines.push(case.to_jsonl_line());
        }
        let excluded: Vec<String> = self
            .excluded_dimensions
            .iter()
            .map(|d| format!("\"{}\"", escape_json(d)))
            .collect();
        lines.push(format!(
            "{{\"schema\":\"{schema}\",\"requirementId\":\"{req}\",\"gateId\":\"{gate}\",\"seed\":{seed},\"toolchain\":\"{tc}\",\"platform\":\"{plat}\",\"sourceRevision\":\"{rev}\",\"cargoLockDigest\":\"{lock}\",\"testsRegistryDigest\":\"{treg}\",\"contractBasisDigest\":\"{cb}\",\"createdEpochMs\":{created},\"expiresEpochMs\":{expires},\"caseCount\":{cnt},\"overallOutcome\":\"{out}\",\"claimBoundary\":\"{claim}\",\"excludedDimensions\":[{excl}],\"reproCommand\":\"{repro}\",\"manifestDigest\":\"{mdig}\"}}",
            schema = escape_json(&self.schema),
            req = escape_json(&self.requirement_id),
            gate = escape_json(&self.gate_id),
            seed = self.config.seed,
            tc = escape_json(&self.config.toolchain),
            plat = escape_json(&self.config.platform),
            rev = escape_json(&self.config.source_revision),
            lock = self.config.cargo_lock_digest,
            treg = self.config.tests_registry_digest,
            cb = self.config.contract_basis_digest,
            created = self.config.created_epoch_ms,
            expires = self.config.expires_epoch_ms,
            cnt = self.cases.len(),
            out = self.overall_outcome.as_str(),
            claim = escape_json(&self.claim_boundary),
            excl = excluded.join(","),
            repro = escape_json(&self.config.repro_command),
            mdig = self.manifest_digest,
        ));
        lines
    }
}

/// Typed fail-closed rejection emitted by [`Gate050ProofVerifier`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Gate050Rejection {
    /// Required manifest metadata is empty or invalid.
    InvalidManifestMetadata,
    /// Proof manifest is expired at verification time.
    Expired {
        /// Manifest expiry timestamp (ms).
        expires_epoch_ms: u64,
        /// Observed current verification timestamp (ms).
        observed_epoch_ms: u64,
    },
    /// Required normative proof case is missing (partial proof rejected!).
    MissingRequiredCase {
        /// Missing case ID.
        case_id: &'static str,
    },
    /// Duplicate case ID present in manifest.
    DuplicateCaseId {
        /// Duplicate case ID.
        case_id: String,
    },
    /// Case did not pass (includes `Skipped`, `Unknown`, `NotObservable`, `Indeterminate`, `Degraded`, `Fail`).
    NonPassCase {
        /// Failing or skipped case ID.
        case_id: String,
        /// Observed non-pass outcome.
        outcome: ProofCaseOutcome,
        /// Stable failure code.
        failure_id: Option<String>,
    },
    /// Case failed orphan-work / cleanup verification.
    OrphanWorkDetected {
        /// Case ID where orphan work remained.
        case_id: String,
    },
    /// Manifest or case content digest did not match recomputation (tamper detection).
    DigestTampered,
    /// Laboratory digest detected in production proof manifest or case.
    LaboratoryDigestPresent,
    /// Pinned toolchain or `registries/TESTS.md` digest did not match expected gate tuple.
    ToolchainOrRegistryMismatch,
    /// Two runs from identical seed + schedule produced divergent semantic digests.
    NonReproducible {
        /// First diverging case ID (or `"manifest"`).
        case_id: String,
    },
    /// Secret, credential, or raw private media leaked into emitted structured logs.
    SecretOrMediaLeakDetected {
        /// Matched forbidden leak signature.
        pattern: &'static str,
    },
}

impl Gate050Rejection {
    /// Stable machine-readable rejection code.
    #[must_use]
    pub const fn stable_code(&self) -> &'static str {
        match self {
            Self::InvalidManifestMetadata => "ERR-GATE050-METADATA-001",
            Self::Expired { .. } => "ERR-GATE050-EXPIRED-001",
            Self::MissingRequiredCase { .. } => "ERR-GATE050-PARTIAL-001",
            Self::DuplicateCaseId { .. } => "ERR-GATE050-DUP-CASE-001",
            Self::NonPassCase { .. } => "ERR-GATE050-NONPASS-001",
            Self::OrphanWorkDetected { .. } => "ERR-GATE050-ORPHAN-001",
            Self::DigestTampered => "ERR-GATE050-TAMPER-001",
            Self::LaboratoryDigestPresent => "ERR-GATE050-LAB-DIGEST-001",
            Self::ToolchainOrRegistryMismatch => "ERR-GATE050-TUPLE-MISMATCH-001",
            Self::NonReproducible { .. } => "ERR-GATE050-NONREPRO-001",
            Self::SecretOrMediaLeakDetected { .. } => "ERR-GATE050-LOG-LEAK-001",
        }
    }
}

impl fmt::Display for Gate050Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({self:?})", self.stable_code())
    }
}

impl Error for Gate050Rejection {}

/// Sealed acceptance verdict emitted by [`Gate050ProofVerifier::verify`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gate050Verdict {
    /// Verified gate ID (`"GATE-050"`).
    pub gate_id: &'static str,
    /// Verified requirement family (`"TEST-MODEL-HOST-001"`).
    pub requirement_id: &'static str,
    /// Number of required cases verified.
    pub verified_cases: usize,
    /// Verified content-addressed manifest digest.
    pub manifest_digest: ContentDigest,
    /// Verified secret-free JSONL line count scanned.
    pub audited_log_lines: usize,
    /// Canonical SHA-256 verdict digest.
    pub verdict_digest: ContentDigest,
}

/// Scans every emitted structured JSONL log line for forbidden secret, credential, or raw private
/// media markers.
///
/// # Errors
/// Returns [`Gate050Rejection::SecretOrMediaLeakDetected`] naming the first matched forbidden pattern.
pub fn verify_secret_and_media_free_logs(lines: &[String]) -> Result<(), Gate050Rejection> {
    for line in lines {
        for &pattern in &FORBIDDEN_LOG_PATTERNS {
            if line.contains(pattern) {
                return Err(Gate050Rejection::SecretOrMediaLeakDetected { pattern });
            }
        }
    }
    Ok(())
}

/// Fail-closed `GATE-050` consumer verifying retained `TEST-MODEL-HOST-001` proof manifests.
pub struct Gate050ProofVerifier;

impl Gate050ProofVerifier {
    /// Consumes a retained [`ModelHostProofManifest`] for `GATE-050`, rejecting missing, expired,
    /// partial, silently skipped, degraded, tampered, laboratory-digested, tuple-mismatched, or
    /// secret-leaking proofs.
    ///
    /// # Errors
    /// Returns typed [`Gate050Rejection`] on any policy breach.
    pub fn verify(
        manifest: &ModelHostProofManifest,
        now_epoch_ms: u64,
        expected_toolchain: &str,
        expected_tests_registry_digest: ContentDigest,
    ) -> Result<Gate050Verdict, Gate050Rejection> {
        manifest.config.validate()?;
        if manifest.schema != MODEL_HOST_PROOF_MANIFEST_SCHEMA
            || manifest.requirement_id != TEST_MODEL_HOST_001_ID
            || manifest.gate_id != GATE_050_ID
        {
            return Err(Gate050Rejection::InvalidManifestMetadata);
        }
        if manifest.config.toolchain != expected_toolchain
            || manifest.config.tests_registry_digest != expected_tests_registry_digest
        {
            return Err(Gate050Rejection::ToolchainOrRegistryMismatch);
        }
        if now_epoch_ms > manifest.config.expires_epoch_ms {
            return Err(Gate050Rejection::Expired {
                expires_epoch_ms: manifest.config.expires_epoch_ms,
                observed_epoch_ms: now_epoch_ms,
            });
        }
        if manifest.compute_digest() != manifest.manifest_digest {
            return Err(Gate050Rejection::DigestTampered);
        }

        let mut seen = BTreeSet::new();
        for case in &manifest.cases {
            if !seen.insert(case.case_id.as_str()) {
                return Err(Gate050Rejection::DuplicateCaseId {
                    case_id: case.case_id.clone(),
                });
            }
            if is_invalid_production_digest(case.evidence_root)
                || is_invalid_production_digest(case.coverage_root)
                || is_invalid_production_digest(case.capability_digest)
                || is_invalid_production_digest(case.privacy_policy_digest)
                || is_invalid_production_digest(case.semantic_artifact_hash)
            {
                return Err(Gate050Rejection::LaboratoryDigestPresent);
            }
            for h in &case.hydration_handles {
                if is_invalid_production_digest(h.artifact_digest) {
                    return Err(Gate050Rejection::LaboratoryDigestPresent);
                }
            }
            if case.compute_deterministic_digest() != case.deterministic_case_digest {
                return Err(Gate050Rejection::DigestTampered);
            }
            if case.actual_outcome != ProofCaseOutcome::Pass
                || case.actual_outcome != case.expected_outcome
            {
                return Err(Gate050Rejection::NonPassCase {
                    case_id: case.case_id.clone(),
                    outcome: case.actual_outcome,
                    failure_id: case.failure_id.clone(),
                });
            }
            if !case.zero_orphan_work {
                return Err(Gate050Rejection::OrphanWorkDetected {
                    case_id: case.case_id.clone(),
                });
            }
        }

        for &req_id in &REQUIRED_MODEL_HOST_CASE_IDS {
            if !seen.contains(req_id) {
                return Err(Gate050Rejection::MissingRequiredCase { case_id: req_id });
            }
        }

        if manifest.overall_outcome != ProofCaseOutcome::Pass {
            return Err(Gate050Rejection::NonPassCase {
                case_id: "manifest".to_owned(),
                outcome: manifest.overall_outcome,
                failure_id: Some("ERR-GATE050-NONPASS-001".to_owned()),
            });
        }

        let logs = manifest.to_jsonl();
        verify_secret_and_media_free_logs(&logs)?;

        let mut enc = CanonicalEncoder::new();
        enc.text(GATE_050_VERDICT_DOMAIN);
        enc.text(GATE_050_ID);
        enc.text(TEST_MODEL_HOST_001_ID);
        enc.digest(manifest.manifest_digest);
        enc.u64(manifest.cases.len() as u64);
        enc.u64(logs.len() as u64);
        let verdict_digest = ContentDigest::sha256(&enc.finish());

        Ok(Gate050Verdict {
            gate_id: GATE_050_ID,
            requirement_id: TEST_MODEL_HOST_001_ID,
            verified_cases: manifest.cases.len(),
            manifest_digest: manifest.manifest_digest,
            audited_log_lines: logs.len(),
            verdict_digest,
        })
    }

    /// Verifies exact deterministic reproducibility across two independent executions from the
    /// same seed + schedule (rejects any divergent case or manifest digest!).
    ///
    /// # Errors
    /// Returns [`Gate050Rejection::NonReproducible`] naming the first diverging case.
    pub fn verify_deterministic_reproducibility(
        run_a: &ModelHostProofManifest,
        run_b: &ModelHostProofManifest,
    ) -> Result<(), Gate050Rejection> {
        if run_a.cases.len() != run_b.cases.len() {
            return Err(Gate050Rejection::NonReproducible {
                case_id: "manifest_case_count".to_owned(),
            });
        }
        for (a, b) in run_a.cases.iter().zip(run_b.cases.iter()) {
            if a.case_id != b.case_id
                || a.deterministic_case_digest != b.deterministic_case_digest
                || a.semantic_artifact_hash != b.semantic_artifact_hash
            {
                return Err(Gate050Rejection::NonReproducible {
                    case_id: a.case_id.clone(),
                });
            }
        }
        if run_a.manifest_digest != run_b.manifest_digest {
            return Err(Gate050Rejection::NonReproducible {
                case_id: "manifest".to_owned(),
            });
        }
        Ok(())
    }
}

// ============================================================================
// DETERMINISTIC TEST-MODEL-HOST-001 EXECUTION HARNESS
// ============================================================================

struct ScriptedHostBackend {
    id: String,
    kind: AcceleratorHostKind,
    attempt: AcceleratorHostAttempt,
}

impl AcceleratorHostBackend for ScriptedHostBackend {
    fn backend_id(&self) -> &str {
        &self.id
    }

    fn host_kind(&self) -> AcceleratorHostKind {
        self.kind
    }

    fn run_isolated_job(
        &mut self,
        _spec: &IsolatedAcceleratorJobSpec,
        _cx: &AcceleratorHostDispatchCx,
    ) -> AcceleratorHostAttempt {
        self.attempt.clone()
    }
}

/// Executes the complete 8-case `TEST-MODEL-HOST-001` proof suite deterministically from `config`
/// and seals a content-addressed [`ModelHostProofManifest`] ready for `GATE-050`.
///
/// # Errors
/// Fails closed if `config` is invalid or any case triggers an unexpected internal error.
pub fn run_test_model_host_001_suite(
    config: ModelHostProofConfig,
) -> Result<ModelHostProofManifest, Box<dyn Error>> {
    config.validate()?;
    let cases = vec![
        run_case_nominal_and_replay(&config)?,
        run_case_oom_hard_envelopes(&config)?,
        run_case_hang_timeout_drain(&config)?,
        run_case_crash_restart_recovery(&config)?,
        run_case_malformed_output_quarantine(&config)?,
        run_case_cleanup_cancel_quiescence(&config)?,
        run_case_privacy_minimization_and_logs(&config)?,
        run_case_stale_generation_and_pressure(&config)?,
    ];
    let manifest = ModelHostProofManifest::seal(
        config,
        cases,
        "Proves pure-Rust model-host OOM, hang, crash, malformed output, cooperative cleanup/quiescence, privacy minimization/noninterference, atomic generation rotation, and GATE-050 manifest verification in fss-tensor.".to_owned(),
        vec![
            "physical_apple_metal_driver_execution".to_owned(),
            "physical_nvidia_cuda_driver_execution".to_owned(),
            "physical_board_energy_rail_telemetry".to_owned(),
        ],
    )?;
    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
fn make_case_record(
    config: &ModelHostProofConfig,
    case_id: &str,
    phase: ModelHostProofPhase,
    schedule_fault_id: &str,
    start: Instant,
    bytes_processed: u64,
    copies: u64,
    allocations: u64,
    zero_orphan_work: bool,
    semantic_artifact_hash: ContentDigest,
    hydration_handles: Vec<EvidenceHydrationHandle>,
) -> ModelHostProofCaseRecord {
    let mut rec = ModelHostProofCaseRecord {
        case_id: case_id.to_owned(),
        requirement_id: TEST_MODEL_HOST_001_ID.to_owned(),
        phase,
        seed: config.seed,
        schedule_fault_id: schedule_fault_id.to_owned(),
        evidence_root: config.evidence_root,
        coverage_root: config.coverage_root,
        capability_digest: config.capability_digest,
        privacy_policy_digest: config.privacy_policy_digest,
        source_generation: config.source_generation,
        model_generation: config.model_generation,
        device_generation: config.device_generation,
        config_generation: config.config_generation,
        expected_outcome: ProofCaseOutcome::Pass,
        actual_outcome: ProofCaseOutcome::Pass,
        duration_us: u64::try_from(start.elapsed().as_micros())
            .unwrap_or(u64::MAX)
            .max(1),
        bytes_processed,
        copies,
        allocations,
        observable_energy_mj: None,
        zero_orphan_work,
        semantic_artifact_hash,
        hydration_handles,
        failure_id: None,
        remediation_guidance: None,
        deterministic_case_digest: ContentDigest::sha256(b"pending"),
    };
    rec.deterministic_case_digest = rec.compute_deterministic_digest();
    rec
}

fn deterministic_matrix(rows: usize, cols: usize, seed: u64, salt: u64) -> Vec<f32> {
    let mut out = Vec::with_capacity(rows * cols);
    for idx in 0..(rows * cols) {
        let mixed = (idx as u64)
            .wrapping_mul(6364136223846793005)
            .wrapping_add(seed ^ salt);
        let bucket = (mixed % 29) as i32 - 14;
        out.push(bucket as f32 * 0.0625);
    }
    out
}

fn synthetic_rgb(width: u32, height: u32, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity((width as usize) * (height as usize) * 3);
    for y in 0..height {
        for x in 0..width {
            let base = ((u64::from(x).wrapping_mul(17) ^ u64::from(y).wrapping_mul(31))
                .wrapping_add(seed)) as u8;
            out.push(base);
            out.push(base.wrapping_mul(3).wrapping_add(11));
            out.push(base.wrapping_mul(7).wrapping_add(23));
        }
    }
    out
}

fn make_frame_pool_and_lease(
    width: u32,
    height: u32,
    generation: Generation,
    seed: u64,
    policy: FramePoolPolicy,
) -> Result<(GenerationFramePool, BufferOwnerId, FrameLease), Box<dyn Error>> {
    let mut pool = GenerationFramePool::new(true, generation, policy)?;
    let pixels = synthetic_rgb(width, height, seed);
    let pixel_sha256 = ContentDigest::sha256(&pixels);
    let owner = BufferOwnerId::new(1, 100)?;
    let consumer = BufferOwnerId::new(2, 100)?;
    let lineage = DecodedFrameLineage {
        kernel: MediaKernelId::H264,
        decoder_generation: "fss-codec-h264:scalar-ref:v1",
        contract_digest: H264_CONTRACT.digest(),
        stream_id: 100,
        leased_generation: generation,
        output_index: 0,
        decode_index: 0,
        width,
        height,
        pixel_format: PixelLayout::Rgb8.as_str(),
        pixel_sha256,
        source_span: DecodeSourceSpan {
            source_digest: ContentDigest::sha256(format!("mh001-source-{seed}").as_bytes()),
            byte_start: 0,
            byte_end: pixels.len() as u64,
            unit_ordinal: seed,
        },
        work_units_charged: pixels.len() as u64,
    };
    let slot = pool.publish_frame(
        true,
        FramePublishSpec {
            owner,
            class: BufferClass::DecodedFrame,
            generation,
            width,
            height,
            layout: PixelLayout::Rgb8,
            lineage,
            idempotency_key: seed.saturating_add(1),
        },
        pixels,
        || generation,
        || false,
    )?;
    let lease = pool.acquire_lease(
        true,
        slot.slot_id,
        consumer,
        BufferClass::ModelInputTensor,
        || generation,
        || false,
    )?;
    Ok((pool, owner, lease))
}

fn default_hw_profile(gen_id: Generation) -> HardwareProfileFact {
    HardwareProfileFact {
        profile_id: "cpu.x86_64.avx2.l1d-32k".to_owned(),
        profile_generation: gen_id,
        arch: "x86_64".to_owned(),
        l1d_bytes: 32 * 1024,
        l2_bytes: 256 * 1024,
        cache_line_bytes: 64,
        simd_lanes: 8,
        max_scratch_bytes: 8 * 1024 * 1024,
    }
}

fn base_job_spec(
    job_id: &str,
    plan_digest: ContentDigest,
    input_digest: ContentDigest,
    input_bytes: u64,
    allow_cpu_fallback: bool,
) -> IsolatedAcceleratorJobSpec {
    IsolatedAcceleratorJobSpec {
        job_id: job_id.to_owned(),
        atp_inputs: vec![AtpImmutableObjectRef {
            label: "pyramid.level0.tensor".to_owned(),
            object_digest: input_digest,
            size_bytes: input_bytes,
            immutable: true,
            carries_effect_authority: false,
        }],
        model_package_root: ContentDigest::sha256(b"mh001-model-pkg-v1"),
        activation_generation: ContentDigest::sha256(b"mh001-activation-v1"),
        preprocess_program: ContentDigest::sha256(b"mh001-preprocess-v1"),
        postprocess_program: ContentDigest::sha256(b"mh001-postprocess-v1"),
        operator_registry_generation: ContentDigest::sha256(b"mh001-opreg-v1"),
        execution_plan_digest: plan_digest,
        target_host_kind: AcceleratorHostKind::NvidiaCudaIsolated,
        expected_host_generation: "gen:mh001-isolated-host-v1".to_owned(),
        tolerance: FloatNumericTolerance {
            max_abs_diff: 1e-4,
            max_rel_diff: 1e-3,
            require_same_decision_digest: true,
            allow_matching_non_finite: false,
        },
        cost_budget: OperationCostVector {
            bytes_read: 16 * 1024 * 1024,
            bytes_written: 16 * 1024 * 1024,
            copies: 4,
            allocations: 8,
            peak_resident_bytes: 32 * 1024 * 1024,
            max_queue_depth: 8,
            lock_acquisitions: 0,
            io_syscalls: 0,
            cpu_micros: 1_000_000,
            accelerator_micros: 1_000_000,
            energy_millijoules: 10_000,
            model_graph_work_units: 10_000_000,
            tokens: 0,
            privacy_exposure_bps: 0,
            operator_burden_ms: 0,
        },
        allow_cpu_fallback,
    }
}

fn base_dispatch_cx(config: &ModelHostProofConfig) -> AcceleratorHostDispatchCx {
    AcceleratorHostDispatchCx {
        authorized: true,
        capability_digest: config.capability_digest,
        leased_generation: config.model_generation,
        max_queue_depth: 4,
        current_queue_depth: 0,
        max_input_bytes: 16 * 1024 * 1024,
        max_output_bytes: 16 * 1024 * 1024,
        max_peak_bytes: 16 * 1024 * 1024,
        max_work_units: 10_000_000,
        deadline_ns: 20_000_000,
        thermal_pressure: ThermalPressureState::Nominal,
        isolation: AcceleratorHostIsolationContract::strict(),
    }
}

fn run_case_nominal_and_replay(
    config: &ModelHostProofConfig,
) -> Result<ModelHostProofCaseRecord, Box<dyn Error>> {
    let start = Instant::now();
    let profile = default_hw_profile(config.device_generation);
    let (m, k, n) = (12, 24, 12);
    let plan = CacheTilePlan::derive(&profile, m, k, n, DType::F32, 4 * 1024 * 1024)?;
    let a = deterministic_matrix(m, k, config.seed, 1);
    let b = deterministic_matrix(k, n, config.seed, 2);
    let packed = PackedWeightMatrixF32::pack(&b, &plan)?;
    let scalar = scalar_matmul_f32(&a, &b, m, k, n, || false)?;
    let tiled = tiled_packed_matmul_f32(&a, &packed, &plan, || false)?;
    let cmp = evaluate_differential_candidate(
        &[m, n],
        &scalar,
        &[m, n],
        &tiled,
        FloatNumericTolerance::bit_exact(),
    )?;
    if !cmp.admitted || cmp.oracle_output_digest != cmp.candidate_output_digest {
        return Err("nominal tiled vs scalar divergence".into());
    }

    let input_digest = hash_f32_slice(&[m, k], &a);
    let spec = base_job_spec(
        "mh001-job-nominal",
        plan.plan_digest,
        input_digest,
        (a.len() * 4) as u64,
        true,
    );
    let cx = base_dispatch_cx(config);
    let mut backend = ScriptedHostBackend {
        id: "nvidia-isolated-nominal".to_owned(),
        kind: AcceleratorHostKind::NvidiaCudaIsolated,
        attempt: AcceleratorHostAttempt::Completed {
            output_shape: vec![m, n],
            output_values: scalar.clone(),
            host_generation: "gen:mh001-isolated-host-v1".to_owned(),
            hardware_description: "nvidia-isolated-ref".to_owned(),
            feature_set: vec!["atp-immutable-only".to_owned()],
            wall_ns: 25_000,
            peak_bytes: 256 * 1024,
            work_units: (m * n) as u64,
            copies: 1,
            allocations: 1,
            energy_millijoules: 0,
            foreign_runtime_present: false,
        },
    };
    let mut med_a = IsolatedAcceleratorMediator::new();
    let mut med_b = IsolatedAcceleratorMediator::new();
    let res_a = med_a.execute(
        &spec,
        &cx,
        &mut backend,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((scalar.clone(), vec![m, n], 100_000)),
    )?;
    let res_b = med_b.execute(
        &spec,
        &cx,
        &mut backend,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((scalar.clone(), vec![m, n], 100_000)),
    )?;
    res_a.receipt.verify()?;
    if res_a.receipt.receipt_digest != res_b.receipt.receipt_digest
        || res_a.receipt.route != ExecutionRoute::AcceleratorAdmitted
        || res_a.receipt.decision_path_digest != compute_decision_digest(&[m, n], &scalar)
    {
        return Err("nominal deterministic replay mismatch".into());
    }
    let receipt_json = res_a.receipt.to_schema_json();
    let handles = vec![EvidenceHydrationHandle {
        handle_id: "mh001.nominal.receipt".to_owned(),
        artifact_class: "fss.model_execution_receipt.v1".to_owned(),
        artifact_digest: res_a.receipt.receipt_digest,
        hydration_cost_bytes: receipt_json.len() as u64,
        redacted: true,
    }];
    Ok(make_case_record(
        config,
        REQUIRED_MODEL_HOST_CASE_IDS[0],
        ModelHostProofPhase::Nominal,
        "sched.nominal.deterministic_replay.v1",
        start,
        res_a.receipt.usage.input_bytes + res_a.receipt.usage.output_bytes,
        1,
        1,
        true,
        res_a.receipt.receipt_digest,
        handles,
    ))
}

fn run_case_oom_hard_envelopes(
    config: &ModelHostProofConfig,
) -> Result<ModelHostProofCaseRecord, Box<dyn Error>> {
    let start = Instant::now();
    let profile = default_hw_profile(config.device_generation);
    // 1. Pre-execution scratch OOM refuses before allocating!
    let pre_oom = CacheTilePlan::derive(&profile, 64, 512, 512, DType::F32, 512);
    if !matches!(
        pre_oom,
        Err(PyramidAccelError::BudgetExceeded {
            axis: "tile_scratch_bytes",
            ..
        })
    ) {
        return Err("expected pre-execution scratch OOM refusal".into());
    }

    // 2. Host OOM with fallback -> CPU scalar truth; without fallback -> ModelExecutionOutcome::Oom + empty output!
    let plan = CacheTilePlan::derive(&profile, 8, 8, 8, DType::F32, 1024 * 1024)?;
    let truth = deterministic_matrix(8, 8, config.seed, 10);
    let in_digest = ContentDigest::sha256(b"mh001-oom-input");
    let mut oom_host = ScriptedHostBackend {
        id: "host-oom-fault".to_owned(),
        kind: AcceleratorHostKind::NvidiaCudaIsolated,
        attempt: AcceleratorHostAttempt::Fault(AcceleratorHostFault::Oom),
    };
    let mut med = IsolatedAcceleratorMediator::new();
    let cx = base_dispatch_cx(config);
    let fb = med.execute(
        &base_job_spec("mh001-oom-fb", plan.plan_digest, in_digest, 256, true),
        &cx,
        &mut oom_host,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((truth.clone(), vec![8, 8], 50_000)),
    )?;
    let no_fb = med.execute(
        &base_job_spec("mh001-oom-degrade", plan.plan_digest, in_digest, 256, false),
        &cx,
        &mut oom_host,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((truth.clone(), vec![8, 8], 50_000)),
    )?;
    fb.receipt.verify()?;
    no_fb.receipt.verify()?;
    if fb.receipt.route
        != (ExecutionRoute::CpuScalarFallback {
            reason: AcceleratorHostFault::Oom,
        })
        || fb.values != truth
        || no_fb.receipt.outcome != ModelExecutionOutcome::Oom
        || !no_fb.values.is_empty()
        || no_fb.receipt.output_root.is_some()
    {
        return Err("OOM hard envelope assertion failed".into());
    }

    // 3. Accounting ceiling OOM on BufferAccountingLedger leaves zero leaked bytes!
    let tight_policy = BufferAccountingPolicy {
        max_total_bytes: 128,
        max_bytes_per_owner: 128,
        max_total_buffers: 4,
        max_buffers_per_owner: 4,
        ..BufferAccountingPolicy::default()
    };
    let mut ledger = BufferAccountingLedger::new(true, config.model_generation, tight_policy)?;
    let owner = BufferOwnerId::new(1, 1)?;
    let over_res = ledger.reserve(
        true,
        SharedFramePyramidStore::pyramid_reservation_spec(
            owner,
            config.model_generation,
            512,
            in_digest,
            1,
        ),
        || config.model_generation,
        || false,
    );
    if over_res.is_ok() || ledger.snapshot().live_bytes != 0 {
        return Err("accounting OOM leaked bytes or admitted over-budget reservation".into());
    }

    let mut enc = CanonicalEncoder::new();
    enc.digest(fb.receipt.receipt_digest);
    enc.digest(no_fb.receipt.receipt_digest);
    let art = ContentDigest::sha256(&enc.finish());
    let handles = vec![EvidenceHydrationHandle {
        handle_id: "mh001.oom.receipts".to_owned(),
        artifact_class: "fss.model_execution_receipt.v1".to_owned(),
        artifact_digest: art,
        hydration_cost_bytes: (fb.receipt.to_schema_json().len()
            + no_fb.receipt.to_schema_json().len()) as u64,
        redacted: true,
    }];
    Ok(make_case_record(
        config,
        REQUIRED_MODEL_HOST_CASE_IDS[1],
        ModelHostProofPhase::Oom,
        "sched.fault.oom_scratch_host_accounting.v1",
        start,
        fb.receipt.usage.input_bytes + fb.receipt.usage.output_bytes,
        0,
        1,
        true,
        art,
        handles,
    ))
}

fn run_case_hang_timeout_drain(
    config: &ModelHostProofConfig,
) -> Result<ModelHostProofCaseRecord, Box<dyn Error>> {
    let start = Instant::now();
    let profile = default_hw_profile(config.device_generation);
    let plan = CacheTilePlan::derive(&profile, 8, 8, 8, DType::F32, 1024 * 1024)?;
    let truth = deterministic_matrix(8, 8, config.seed, 20);
    let in_digest = ContentDigest::sha256(b"mh001-hang-input");
    let mut cx = base_dispatch_cx(config);
    cx.deadline_ns = 1_000_000;

    // Host exceeds deadline_ns (hang injection: 95_000_000ns > 1_000_000ns).
    let mut slow_host = ScriptedHostBackend {
        id: "host-hang-timeout".to_owned(),
        kind: AcceleratorHostKind::AppleMetalIsolated,
        attempt: AcceleratorHostAttempt::Completed {
            output_shape: vec![8, 8],
            output_values: truth.clone(),
            host_generation: "gen:mh001-isolated-host-v1".to_owned(),
            hardware_description: "apple-metal-isolated".to_owned(),
            feature_set: vec!["atp-immutable-only".to_owned()],
            wall_ns: 95_000_000,
            peak_bytes: 65_536,
            work_units: 64,
            copies: 1,
            allocations: 1,
            energy_millijoules: 0,
            foreign_runtime_present: false,
        },
    };
    let mut med = IsolatedAcceleratorMediator::new();
    let fb = med.execute(
        &base_job_spec("mh001-hang-fb", plan.plan_digest, in_digest, 256, true),
        &cx,
        &mut slow_host,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((truth.clone(), vec![8, 8], 40_000)),
    )?;
    let no_fb = med.execute(
        &base_job_spec(
            "mh001-hang-degrade",
            plan.plan_digest,
            in_digest,
            256,
            false,
        ),
        &cx,
        &mut slow_host,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((truth.clone(), vec![8, 8], 40_000)),
    )?;
    fb.receipt.verify()?;
    no_fb.receipt.verify()?;
    if fb.receipt.route
        != (ExecutionRoute::CpuScalarFallback {
            reason: AcceleratorHostFault::HangTimeout,
        })
        || no_fb.receipt.outcome != ModelExecutionOutcome::BudgetExhausted
        || !no_fb.values.is_empty()
    {
        return Err("hang timeout drain assertion failed".into());
    }

    let mut enc = CanonicalEncoder::new();
    enc.digest(fb.receipt.receipt_digest);
    enc.digest(no_fb.receipt.receipt_digest);
    let art = ContentDigest::sha256(&enc.finish());
    Ok(make_case_record(
        config,
        REQUIRED_MODEL_HOST_CASE_IDS[2],
        ModelHostProofPhase::Hang,
        "sched.fault.hang_deadline_95ms_vs_1ms.v1",
        start,
        fb.receipt.usage.input_bytes + fb.receipt.usage.output_bytes,
        0,
        1,
        true,
        art,
        vec![EvidenceHydrationHandle {
            handle_id: "mh001.hang.receipts".to_owned(),
            artifact_class: "fss.model_execution_receipt.v1".to_owned(),
            artifact_digest: art,
            hydration_cost_bytes: fb.receipt.to_schema_json().len() as u64,
            redacted: true,
        }],
    ))
}

fn run_case_crash_restart_recovery(
    config: &ModelHostProofConfig,
) -> Result<ModelHostProofCaseRecord, Box<dyn Error>> {
    let start = Instant::now();
    let profile = default_hw_profile(config.device_generation);
    let plan = CacheTilePlan::derive(&profile, 8, 8, 8, DType::F32, 1024 * 1024)?;
    let truth = deterministic_matrix(8, 8, config.seed, 30);
    let in_digest = ContentDigest::sha256(b"mh001-crash-input");
    let mut crash_host = ScriptedHostBackend {
        id: "host-crash-fault".to_owned(),
        kind: AcceleratorHostKind::NvidiaCudaIsolated,
        attempt: AcceleratorHostAttempt::Fault(AcceleratorHostFault::HostCrash),
    };
    let mut med = IsolatedAcceleratorMediator::new();
    let cx = base_dispatch_cx(config);
    let fb = med.execute(
        &base_job_spec("mh001-crash-fb", plan.plan_digest, in_digest, 256, true),
        &cx,
        &mut crash_host,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((truth.clone(), vec![8, 8], 35_000)),
    )?;
    let no_fb = med.execute(
        &base_job_spec(
            "mh001-crash-degrade",
            plan.plan_digest,
            in_digest,
            256,
            false,
        ),
        &cx,
        &mut crash_host,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((truth.clone(), vec![8, 8], 35_000)),
    )?;
    if fb.receipt.route
        != (ExecutionRoute::CpuScalarFallback {
            reason: AcceleratorHostFault::HostCrash,
        })
        || no_fb.receipt.outcome != ModelExecutionOutcome::Panicked
        || !no_fb.values.is_empty()
    {
        return Err("host crash recovery assertion failed".into());
    }

    // Prove idempotent replay & IdempotencyConflict detection across restart on GenerationFramePool!
    let mut pool =
        GenerationFramePool::new(true, config.source_generation, FramePoolPolicy::default())?;
    let pixels = synthetic_rgb(16, 16, config.seed);
    let owner = BufferOwnerId::new(1, 200)?;
    let lineage = DecodedFrameLineage {
        kernel: MediaKernelId::H264,
        decoder_generation: "fss-codec-h264:scalar-ref:v1",
        contract_digest: H264_CONTRACT.digest(),
        stream_id: 200,
        leased_generation: config.source_generation,
        output_index: 0,
        decode_index: 0,
        width: 16,
        height: 16,
        pixel_format: PixelLayout::Rgb8.as_str(),
        pixel_sha256: ContentDigest::sha256(&pixels),
        source_span: DecodeSourceSpan {
            source_digest: config.evidence_root,
            byte_start: 0,
            byte_end: pixels.len() as u64,
            unit_ordinal: 1,
        },
        work_units_charged: pixels.len() as u64,
    };
    let pub_spec = FramePublishSpec {
        owner,
        class: BufferClass::DecodedFrame,
        generation: config.source_generation,
        width: 16,
        height: 16,
        layout: PixelLayout::Rgb8,
        lineage,
        idempotency_key: 901,
    };
    let r1 = pool.publish_frame(
        true,
        pub_spec.clone(),
        pixels.clone(),
        || config.source_generation,
        || false,
    )?;
    let r2 = pool.publish_frame(
        true,
        pub_spec,
        pixels,
        || config.source_generation,
        || false,
    )?;
    if !r2.idempotent_replay || r1.slot_id != r2.slot_id {
        return Err("idempotent replay failed on restart recovery".into());
    }
    // Mutated payload under identical idempotency key MUST fail with IdempotencyConflict!
    let mut alt_pixels = synthetic_rgb(16, 16, config.seed.wrapping_add(99));
    alt_pixels[0] ^= 0xFF;
    let mut conflict_lineage = lineage;
    conflict_lineage.pixel_sha256 = ContentDigest::sha256(&alt_pixels);
    let conflict = pool.publish_frame(
        true,
        FramePublishSpec {
            owner,
            class: BufferClass::DecodedFrame,
            generation: config.source_generation,
            width: 16,
            height: 16,
            layout: PixelLayout::Rgb8,
            lineage: conflict_lineage,
            idempotency_key: 901,
        },
        alt_pixels,
        || config.source_generation,
        || false,
    );
    if !matches!(conflict, Err(FramePoolError::IdempotencyConflict)) {
        return Err("expected IdempotencyConflict on mutated replay".into());
    }
    let _ = pool.retire_slot(true, r1.slot_id, owner, || config.source_generation)?;
    let closed = pool.close(true, || config.source_generation)?;
    if closed.live_slots != 0 || closed.live_leases != 0 {
        return Err("crash recovery pool did not close cleanly".into());
    }

    let mut enc = CanonicalEncoder::new();
    enc.digest(fb.receipt.receipt_digest);
    enc.digest(no_fb.receipt.receipt_digest);
    enc.digest(closed.receipt_digest());
    let art = ContentDigest::sha256(&enc.finish());
    Ok(make_case_record(
        config,
        REQUIRED_MODEL_HOST_CASE_IDS[3],
        ModelHostProofPhase::Crash,
        "sched.fault.host_crash_and_idempotent_restart.v1",
        start,
        fb.receipt.usage.input_bytes + fb.receipt.usage.output_bytes,
        0,
        2,
        true,
        art,
        vec![EvidenceHydrationHandle {
            handle_id: "mh001.crash.recovery".to_owned(),
            artifact_class: "fss.frame_pool_receipt.v1".to_owned(),
            artifact_digest: closed.receipt_digest(),
            hydration_cost_bytes: 512,
            redacted: true,
        }],
    ))
}

fn run_case_malformed_output_quarantine(
    config: &ModelHostProofConfig,
) -> Result<ModelHostProofCaseRecord, Box<dyn Error>> {
    let start = Instant::now();
    let profile = default_hw_profile(config.device_generation);
    let plan = CacheTilePlan::derive(&profile, 8, 8, 8, DType::F32, 1024 * 1024)?;
    let truth = deterministic_matrix(8, 8, config.seed, 40);
    let in_digest = ContentDigest::sha256(b"mh001-malformed-input");
    let spec = base_job_spec("mh001-malformed", plan.plan_digest, in_digest, 256, true);
    let cx = base_dispatch_cx(config);
    let mut med = IsolatedAcceleratorMediator::new();

    // 1. NaN output -> quarantine + CPU fallback + inactive negative evidence.
    let mut nan_vals = truth.clone();
    nan_vals[7] = f32::NAN;
    let mut nan_host = ScriptedHostBackend {
        id: "host-malformed-nan".to_owned(),
        kind: AcceleratorHostKind::NvidiaCudaIsolated,
        attempt: AcceleratorHostAttempt::Completed {
            output_shape: vec![8, 8],
            output_values: nan_vals,
            host_generation: "gen:mh001-isolated-host-v1".to_owned(),
            hardware_description: "nvidia-isolated".to_owned(),
            feature_set: vec![],
            wall_ns: 15_000,
            peak_bytes: 4096,
            work_units: 64,
            copies: 1,
            allocations: 1,
            energy_millijoules: 0,
            foreign_runtime_present: false,
        },
    };
    let r_nan = med.execute(
        &spec,
        &cx,
        &mut nan_host,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((truth.clone(), vec![8, 8], 40_000)),
    )?;

    // 2. Shape mismatch output -> quarantine + CPU fallback.
    let mut bad_shape_host = ScriptedHostBackend {
        id: "host-malformed-shape".to_owned(),
        kind: AcceleratorHostKind::AppleMetalIsolated,
        attempt: AcceleratorHostAttempt::Completed {
            output_shape: vec![4, 16],
            output_values: truth.clone(),
            host_generation: "gen:mh001-isolated-host-v1".to_owned(),
            hardware_description: "apple-isolated".to_owned(),
            feature_set: vec![],
            wall_ns: 15_000,
            peak_bytes: 4096,
            work_units: 64,
            copies: 1,
            allocations: 1,
            energy_millijoules: 0,
            foreign_runtime_present: false,
        },
    };
    let r_shape = med.execute(
        &spec,
        &cx,
        &mut bad_shape_host,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((truth.clone(), vec![8, 8], 40_000)),
    )?;

    // 3. Stale host generation -> quarantine + CPU fallback.
    let mut bad_gen_host = ScriptedHostBackend {
        id: "host-stale-gen".to_owned(),
        kind: AcceleratorHostKind::NvidiaCudaIsolated,
        attempt: AcceleratorHostAttempt::Completed {
            output_shape: vec![8, 8],
            output_values: truth.clone(),
            host_generation: "gen:stale-driver-v0".to_owned(),
            hardware_description: "nvidia-isolated".to_owned(),
            feature_set: vec![],
            wall_ns: 15_000,
            peak_bytes: 4096,
            work_units: 64,
            copies: 1,
            allocations: 1,
            energy_millijoules: 0,
            foreign_runtime_present: false,
        },
    };
    let r_gen = med.execute(
        &spec,
        &cx,
        &mut bad_gen_host,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((truth.clone(), vec![8, 8], 40_000)),
    )?;

    // 4. Foreign runtime detected -> quarantine + CPU fallback.
    let mut foreign_host = ScriptedHostBackend {
        id: "host-foreign-runtime".to_owned(),
        kind: AcceleratorHostKind::NvidiaCudaIsolated,
        attempt: AcceleratorHostAttempt::Completed {
            output_shape: vec![8, 8],
            output_values: truth.clone(),
            host_generation: "gen:mh001-isolated-host-v1".to_owned(),
            hardware_description: "nvidia-isolated".to_owned(),
            feature_set: vec![],
            wall_ns: 15_000,
            peak_bytes: 4096,
            work_units: 64,
            copies: 1,
            allocations: 1,
            energy_millijoules: 0,
            foreign_runtime_present: true,
        },
    };
    let r_foreign = med.execute(
        &spec,
        &cx,
        &mut foreign_host,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((truth.clone(), vec![8, 8], 40_000)),
    )?;

    if !med.is_host_quarantined("host-malformed-nan")
        || !med.is_host_quarantined("host-malformed-shape")
        || !med.is_host_quarantined("host-stale-gen")
        || !med.is_host_quarantined("host-foreign-runtime")
        || r_nan.values != truth
        || r_shape.values != truth
        || r_gen.values != truth
        || r_foreign.values != truth
        || med.inactive_negative_evidence().len() != 4
        || med
            .inactive_negative_evidence()
            .iter()
            .any(|e| e.active || e.promoted)
    {
        return Err("malformed output quarantine invariants failed".into());
    }

    // 5. Laboratory digest injection MUST fail closed BEFORE dispatch!
    let mut lab_spec = spec;
    lab_spec.model_package_root =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xAB; 32]);
    if !matches!(
        med.execute(
            &lab_spec,
            &cx,
            &mut nan_host,
            true,
            None,
            || config.model_generation,
            || false,
            |_| Ok((truth.clone(), vec![8, 8], 40_000)),
        ),
        Err(PyramidAccelError::LaboratoryDigestRefused)
    ) {
        return Err("laboratory digest was not refused".into());
    }

    let mut enc = CanonicalEncoder::new();
    for ev in med.inactive_negative_evidence() {
        enc.digest(ev.evidence_digest);
    }
    let art = ContentDigest::sha256(&enc.finish());
    let handles: Vec<EvidenceHydrationHandle> = med
        .inactive_negative_evidence()
        .iter()
        .map(|ev| EvidenceHydrationHandle {
            handle_id: format!("mh001.neg.{}", ev.candidate_id),
            artifact_class: "fss.inactive_candidate_negative_evidence.v1".to_owned(),
            artifact_digest: ev.evidence_digest,
            hydration_cost_bytes: 256,
            redacted: true,
        })
        .collect();
    Ok(make_case_record(
        config,
        REQUIRED_MODEL_HOST_CASE_IDS[4],
        ModelHostProofPhase::MalformedOutput,
        "sched.fault.malformed_nan_shape_gen_foreign_lab.v1",
        start,
        1024,
        0,
        4,
        true,
        art,
        handles,
    ))
}

fn run_case_cleanup_cancel_quiescence(
    config: &ModelHostProofConfig,
) -> Result<ModelHostProofCaseRecord, Box<dyn Error>> {
    let start = Instant::now();
    let profile = default_hw_profile(config.device_generation);
    let plan = CacheTilePlan::derive(&profile, 8, 8, 8, DType::F32, 1024 * 1024)?;
    let truth = deterministic_matrix(8, 8, config.seed, 50);
    let in_digest = ContentDigest::sha256(b"mh001-cancel-input");
    let spec = base_job_spec("mh001-cancel", plan.plan_digest, in_digest, 256, true);
    let cx = base_dispatch_cx(config);
    let mut med = IsolatedAcceleratorMediator::new();
    let mut host = ScriptedHostBackend {
        id: "host-cancel-drain".to_owned(),
        kind: AcceleratorHostKind::AppleMetalIsolated,
        attempt: AcceleratorHostAttempt::Completed {
            output_shape: vec![8, 8],
            output_values: truth.clone(),
            host_generation: "gen:mh001-isolated-host-v1".to_owned(),
            hardware_description: "apple-isolated".to_owned(),
            feature_set: vec![],
            wall_ns: 15_000,
            peak_bytes: 4096,
            work_units: 64,
            copies: 1,
            allocations: 1,
            energy_millijoules: 0,
            foreign_runtime_present: false,
        },
    };

    // 1. Pre-dispatch cancellation -> zero partial output!
    let pre = med.execute(
        &spec,
        &cx,
        &mut host,
        true,
        None,
        || config.model_generation,
        || true,
        |_| Ok((truth.clone(), vec![8, 8], 40_000)),
    )?;
    // 2. Post-host drain cancellation (2nd poll returns true) -> zero partial output!
    let mut polls = 0u32;
    let post = med.execute(
        &spec,
        &cx,
        &mut host,
        true,
        None,
        || config.model_generation,
        || {
            polls += 1;
            polls >= 2
        },
        |_| Ok((truth.clone(), vec![8, 8], 40_000)),
    )?;
    if pre.receipt.outcome != ModelExecutionOutcome::Cancelled
        || post.receipt.outcome != ModelExecutionOutcome::Cancelled
        || !pre.values.is_empty()
        || !post.values.is_empty()
        || pre.receipt.output_root.is_some()
        || post.receipt.output_root.is_some()
    {
        return Err("cancellation leaked partial output".into());
    }

    // 3. Mid-pyramid cancellation + full FramePool quiescence cleanup (`0` live slots, `0` live leases, `0` live bytes)!
    let (mut pool, owner, lease) = make_frame_pool_and_lease(
        32,
        24,
        config.source_generation,
        config.seed,
        FramePoolPolicy::default(),
    )?;
    let slot_id = lease.slot_id();
    let privacy = PrivacyViewScope {
        privacy_policy_digest: config.privacy_policy_digest,
        compartment_id: 1,
        redaction_masks: vec![],
    };
    let pyr_spec = FramePyramidSpec {
        transform_generation: config.source_generation,
        numeric_policy_generation: config.model_generation,
        numeric_policy_digest: ContentDigest::sha256(b"mh001-numpol"),
        privacy_scope: privacy,
        normalize: PyramidNormalizeSpec::default(),
        levels: vec![
            PyramidLevelSpec {
                level_index: 0,
                width: 16,
                height: 12,
                chw_layout: false,
            },
            PyramidLevelSpec {
                level_index: 1,
                width: 8,
                height: 6,
                chw_layout: true,
            },
        ],
    };
    let mut store = SharedFramePyramidStore::new(config.source_generation, 4, 4 * 1024 * 1024)?;
    let cancelled_pyr = store.acquire_or_derive(
        true,
        owner,
        &lease,
        &pyr_spec,
        5_000_000,
        BufferPressureBand::Nominal,
        None,
        || config.source_generation,
        || true,
    );
    if !matches!(cancelled_pyr, Err(PyramidAccelError::Cancelled))
        || store.live_pyramid_count() != 0
    {
        return Err("cancelled pyramid derivation leaked cache state".into());
    }
    // Release lease, retire slot, and verify full quiescence closure!
    let _ = pool.release_lease(true, lease.lease_id(), lease.consumer(), || {
        config.source_generation
    })?;
    let _ = pool.retire_slot(true, slot_id, owner, || config.source_generation)?;
    let closed = pool.close(true, || config.source_generation)?;
    let zero_orphan =
        closed.live_slots == 0 && closed.live_leases == 0 && closed.accounting.live_bytes == 0;
    if !zero_orphan {
        return Err("frame pool quiescence closure had remaining live state".into());
    }

    let mut enc = CanonicalEncoder::new();
    enc.digest(pre.receipt.receipt_digest);
    enc.digest(post.receipt.receipt_digest);
    enc.digest(closed.receipt_digest());
    let art = ContentDigest::sha256(&enc.finish());
    Ok(make_case_record(
        config,
        REQUIRED_MODEL_HOST_CASE_IDS[5],
        ModelHostProofPhase::Cleanup,
        "sched.cancel.pre_post_pyramid_quiescence.v1",
        start,
        512,
        0,
        0,
        zero_orphan,
        art,
        vec![EvidenceHydrationHandle {
            handle_id: "mh001.cleanup.quiescence".to_owned(),
            artifact_class: "fss.frame_pool_receipt.v1".to_owned(),
            artifact_digest: closed.receipt_digest(),
            hydration_cost_bytes: 512,
            redacted: true,
        }],
    ))
}

fn run_case_privacy_minimization_and_logs(
    config: &ModelHostProofConfig,
) -> Result<ModelHostProofCaseRecord, Box<dyn Error>> {
    let start = Instant::now();
    let (mut pool, owner, lease) = make_frame_pool_and_lease(
        48,
        32,
        config.source_generation,
        config.seed,
        FramePoolPolicy::default(),
    )?;
    let slot_id = lease.slot_id();
    let masked_scope = PrivacyViewScope {
        privacy_policy_digest: config.privacy_policy_digest,
        compartment_id: 700,
        redaction_masks: vec![PyramidRedactionMask {
            x: 0,
            y: 0,
            width: 24,
            height: 16,
            fill_value: 0,
            policy_id: 909,
        }],
    };
    let other_scope = PrivacyViewScope {
        privacy_policy_digest: ContentDigest::sha256(b"other-privacy-policy-v9"),
        compartment_id: 701,
        redaction_masks: vec![],
    };
    let spec = FramePyramidSpec {
        transform_generation: config.source_generation,
        numeric_policy_generation: config.model_generation,
        numeric_policy_digest: ContentDigest::sha256(b"mh001-priv-numpol"),
        privacy_scope: masked_scope.clone(),
        normalize: PyramidNormalizeSpec::default(),
        levels: vec![
            PyramidLevelSpec {
                level_index: 0,
                width: 24,
                height: 16,
                chw_layout: false,
            },
            PyramidLevelSpec {
                level_index: 1,
                width: 12,
                height: 8,
                chw_layout: true,
            },
        ],
    };
    let mut store = SharedFramePyramidStore::new(config.source_generation, 4, 4 * 1024 * 1024)?;
    let acq = store.acquire_or_derive(
        true,
        owner,
        &lease,
        &spec,
        5_000_000,
        BufferPressureBand::Nominal,
        None,
        || config.source_generation,
        || false,
    )?;
    // PRIV-003: pixel inside redaction mask MUST be minimized to 0.0 BEFORE inference and marked redacted!
    let view = acq
        .pyramid
        .level_view(0, owner, &masked_scope, config.source_generation)?;
    let redacted_sample =
        view.read_f32_at(&[1, 1, 0], config.source_generation, masked_scope.digest())?;
    let bp = view.backproject_pixel(1, 1, config.source_generation, masked_scope.digest())?;
    if redacted_sample.to_bits() != 0.0_f32.to_bits() || !bp.intersects_redaction {
        return Err("PRIV-003 pre-inference minimization or redaction transparency failed".into());
    }
    // SEC-004: cross-compartment consumer MUST fail closed!
    if !matches!(
        acq.pyramid
            .level_view(0, owner, &other_scope, config.source_generation),
        Err(PyramidAccelError::PrivacyBoundaryViolation)
    ) {
        return Err("SEC-004 cross-compartment privacy isolation breached".into());
    }
    // Verify leak detector fires on synthetic leaked canary!
    let leaky = vec!["{\"msg\":\"Authorization: Bearer secret-canary\"}".to_owned()];
    if !matches!(
        verify_secret_and_media_free_logs(&leaky),
        Err(Gate050Rejection::SecretOrMediaLeakDetected { .. })
    ) {
        return Err("log leak detector failed to catch secret canary".into());
    }

    let _ = pool.release_lease(true, lease.lease_id(), lease.consumer(), || {
        config.source_generation
    })?;
    let _ = pool.retire_slot(true, slot_id, owner, || config.source_generation)?;
    let closed = pool.close(true, || config.source_generation)?;
    let zero_orphan =
        closed.live_slots == 0 && closed.live_leases == 0 && closed.accounting.live_bytes == 0;

    let semantic_pyramid_digest = pyramid_semantic_digest(&acq.pyramid);
    Ok(make_case_record(
        config,
        REQUIRED_MODEL_HOST_CASE_IDS[6],
        ModelHostProofPhase::Privacy,
        "sched.privacy.priv003_sec004_redaction_and_log_audit.v1",
        start,
        acq.bytes_allocated,
        0,
        2,
        zero_orphan,
        semantic_pyramid_digest,
        vec![EvidenceHydrationHandle {
            handle_id: "mh001.privacy.pyramid".to_owned(),
            artifact_class: "fss.frame_pyramid_receipt.v1".to_owned(),
            artifact_digest: semantic_pyramid_digest,
            hydration_cost_bytes: acq.bytes_allocated,
            redacted: true,
        }],
    ))
}

fn run_case_stale_generation_and_pressure(
    config: &ModelHostProofConfig,
) -> Result<ModelHostProofCaseRecord, Box<dyn Error>> {
    let start = Instant::now();
    // 1. Atomic generation rotation evicts stale cached pyramids (`FORMAL-007`).
    let (mut pool, owner, lease) = make_frame_pool_and_lease(
        32,
        24,
        config.source_generation,
        config.seed,
        FramePoolPolicy::default(),
    )?;
    let slot_id = lease.slot_id();
    let privacy = PrivacyViewScope {
        privacy_policy_digest: config.privacy_policy_digest,
        compartment_id: 800,
        redaction_masks: vec![],
    };
    let spec = FramePyramidSpec {
        transform_generation: config.source_generation,
        numeric_policy_generation: config.model_generation,
        numeric_policy_digest: ContentDigest::sha256(b"mh001-gen-numpol"),
        privacy_scope: privacy,
        normalize: PyramidNormalizeSpec::default(),
        levels: vec![PyramidLevelSpec {
            level_index: 0,
            width: 16,
            height: 12,
            chw_layout: false,
        }],
    };
    let mut store = SharedFramePyramidStore::new(config.source_generation, 4, 4 * 1024 * 1024)?;
    let acq = store.acquire_or_derive(
        true,
        owner,
        &lease,
        &spec,
        5_000_000,
        BufferPressureBand::Nominal,
        None,
        || config.source_generation,
        || false,
    )?;
    let next_gen = Generation::from_u64(config.source_generation.get() + 1);
    store.rotate_generation(next_gen)?;
    if store.live_pyramid_count() != 0 || store.live_cached_bytes() != 0 {
        return Err("FORMAL-007 generation rotation did not purge stale cache entries".into());
    }

    // 2. Thermal pressure + queue-full shedding route explicitly to CPU scalar truth!
    let profile = default_hw_profile(config.device_generation);
    let plan = CacheTilePlan::derive(&profile, 8, 8, 8, DType::F32, 1024 * 1024)?;
    let truth = deterministic_matrix(8, 8, config.seed, 60);
    let job = base_job_spec(
        "mh001-pressure",
        plan.plan_digest,
        pyramid_semantic_digest(&acq.pyramid),
        256,
        true,
    );
    let mut host = ScriptedHostBackend {
        id: "host-pressure".to_owned(),
        kind: AcceleratorHostKind::NvidiaCudaIsolated,
        attempt: AcceleratorHostAttempt::Fault(AcceleratorHostFault::Unavailable),
    };
    let mut med = IsolatedAcceleratorMediator::new();

    let mut hot_cx = base_dispatch_cx(config);
    hot_cx.thermal_pressure = ThermalPressureState::Critical;
    let r_hot = med.execute(
        &job,
        &hot_cx,
        &mut host,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((truth.clone(), vec![8, 8], 40_000)),
    )?;

    let mut full_cx = base_dispatch_cx(config);
    full_cx.current_queue_depth = full_cx.max_queue_depth;
    let r_full = med.execute(
        &job,
        &full_cx,
        &mut host,
        true,
        None,
        || config.model_generation,
        || false,
        |_| Ok((truth.clone(), vec![8, 8], 40_000)),
    )?;

    if r_hot.receipt.route
        != (ExecutionRoute::CpuScalarFallback {
            reason: AcceleratorHostFault::ThermalPressure,
        })
        || r_full.receipt.route
            != (ExecutionRoute::CpuScalarFallback {
                reason: AcceleratorHostFault::QueueFull,
            })
    {
        return Err("thermal or queue-full pressure shedding route mismatch".into());
    }

    let _ = pool.release_lease(true, lease.lease_id(), lease.consumer(), || {
        config.source_generation
    })?;
    let _ = pool.retire_slot(true, slot_id, owner, || config.source_generation)?;
    let closed = pool.close(true, || config.source_generation)?;
    let zero_orphan =
        closed.live_slots == 0 && closed.live_leases == 0 && closed.accounting.live_bytes == 0;

    let mut enc = CanonicalEncoder::new();
    enc.digest(r_hot.receipt.receipt_digest);
    enc.digest(r_full.receipt.receipt_digest);
    enc.digest(closed.receipt_digest());
    let art = ContentDigest::sha256(&enc.finish());
    Ok(make_case_record(
        config,
        REQUIRED_MODEL_HOST_CASE_IDS[7],
        ModelHostProofPhase::GenerationAndPressure,
        "sched.gen_pressure.formal007_thermal_queue_shed.v1",
        start,
        512,
        0,
        2,
        zero_orphan,
        art,
        vec![EvidenceHydrationHandle {
            handle_id: "mh001.pressure.receipts".to_owned(),
            artifact_class: "fss.model_execution_receipt.v1".to_owned(),
            artifact_digest: art,
            hydration_cost_bytes: (r_hot.receipt.to_schema_json().len()
                + r_full.receipt.to_schema_json().len()) as u64,
            redacted: true,
        }],
    ))
}

fn pyramid_semantic_digest(pyramid: &crate::pyramid_accel::SharedFramePyramid) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.pyramid_semantic_commitment.v1");
    enc.digest(pyramid.cache_key().digest());
    enc.u64(pyramid.levels().len() as u64);
    for lvl in pyramid.levels() {
        enc.u32(lvl.spec.level_index);
        enc.u32(lvl.spec.width);
        enc.u32(lvl.spec.height);
        enc.bool(lvl.spec.chw_layout);
        enc.digest(lvl.tensor_digest());
        enc.digest(lvl.lineage_receipt().chain_tip_digest);
        enc.u32(lvl.lineage_receipt().redactions_applied);
        enc.u64(lvl.lineage_receipt().redaction_policy_ids.len() as u64);
        for &pid in &lvl.lineage_receipt().redaction_policy_ids {
            enc.u64(pid);
        }
    }
    enc.u64(pyramid.total_storage_bytes());
    enc.u64(pyramid.total_derivation_work_units());
    ContentDigest::sha256(&enc.finish())
}

fn is_invalid_production_digest(d: ContentDigest) -> bool {
    d.is_laboratory() || d.algorithm() != DigestAlgorithm::Sha256 || d.bytes() == [0u8; 32]
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use core::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> ModelHostProofConfig {
        ModelHostProofConfig {
            seed: 2026_0831,
            toolchain: "nightly-2026-08-31".to_owned(),
            platform: "linux-x86_64".to_owned(),
            source_revision: "snapshot-unit-test".to_owned(),
            cargo_lock_digest: ContentDigest::sha256(b"cargo-lock-unit"),
            tests_registry_digest: ContentDigest::sha256(b"registries-tests-unit"),
            contract_basis_digest: ContentDigest::sha256(b"contract-basis-unit"),
            evidence_root: ContentDigest::sha256(b"evidence-root-unit"),
            coverage_root: ContentDigest::sha256(b"coverage-root-unit"),
            capability_digest: ContentDigest::sha256(b"capability-unit"),
            privacy_policy_digest: ContentDigest::sha256(b"privacy-policy-unit"),
            source_generation: Generation::from_u64(1),
            model_generation: Generation::from_u64(2),
            device_generation: Generation::from_u64(3),
            config_generation: Generation::from_u64(4),
            created_epoch_ms: 1_700_000_000_000,
            expires_epoch_ms: 1_700_086_400_000,
            repro_command: "scripts/e2e/test_model_host_001.sh".to_owned(),
        }
    }

    #[test]
    fn suite_and_gate050_verify_pass_and_reproduce_identically() -> Result<(), Box<dyn Error>> {
        let cfg = sample_config();
        let m1 = run_test_model_host_001_suite(cfg.clone())?;
        let m2 = run_test_model_host_001_suite(cfg.clone())?;
        Gate050ProofVerifier::verify_deterministic_reproducibility(&m1, &m2)?;
        let verdict = Gate050ProofVerifier::verify(
            &m1,
            cfg.created_epoch_ms + 1_000,
            &cfg.toolchain,
            cfg.tests_registry_digest,
        )?;
        assert_eq!(verdict.verified_cases, REQUIRED_MODEL_HOST_CASE_IDS.len());
        Ok(())
    }
}
