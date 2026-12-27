#![forbid(unsafe_code)]
//! Historical owner observations for bounded controls, independent of dispatch bookkeeping.

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, DigestAlgorithm, OperationId,
};

use crate::control::BoundedControlOp;
use crate::status::MAX_CAMERA_ID_BYTES;

#[path = "control_outcome/snapshot.rs"]
mod snapshot;
pub use snapshot::{MAX_SNAPSHOT_ROOT_ID_BYTES, SnapshotSourceReceipt};

/// Canonical domain for an original operation's immutable owner observation.
pub const CONTROL_OUTCOME_DIGEST_DOMAIN: &str = "fss.daemon.control_outcome.v1";

/// Closed reasons a manifest was not activated by its original executor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestReloadRefusal {
    /// The control owner was unavailable or shutting down.
    OwnerUnavailable,
    /// No configured source exists.
    SourceUnavailable,
    /// Bounded source loading or validation failed.
    InvalidSource,
    /// The approved active/candidate generation pair no longer matched.
    GenerationChanged,
    /// At least one changed field requires a new daemon instance.
    RestartRequired,
    /// Preparing the replacement perception engine failed before activation.
    PerceptionFailed,
}

impl ManifestReloadRefusal {
    /// Stable non-secret reason label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OwnerUnavailable => "owner_unavailable",
            Self::SourceUnavailable => "source_unavailable",
            Self::InvalidSource => "invalid_source",
            Self::GenerationChanged => "generation_changed",
            Self::RestartRequired => "restart_required",
            Self::PerceptionFailed => "perception_failed",
        }
    }
}

/// Closed reasons the original snapshot command produced no verified snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotUnavailableReason {
    /// The addressed camera no longer exists in the executing owner.
    CameraUnavailable,
    /// No frame was present in the camera's bounded ring.
    NoBufferedFrame,
    /// Retention is pinned and cannot admit the requested source publication.
    RetentionBlocked,
}

impl SnapshotUnavailableReason {
    /// Stable non-secret reason label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CameraUnavailable => "camera_unavailable",
            Self::NoBufferedFrame => "no_buffered_frame",
            Self::RetentionBlocked => "retention_blocked",
        }
    }
}

/// One bounded scrub pass verdict, not permanent disk qualification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScrubObservationVerdict {
    /// Full stable corpus observed without corruption.
    Clean,
    /// Corpus is partial or changed during observation.
    Degraded,
    /// A source defect was detected.
    Failed,
}
impl ScrubObservationVerdict {
    /// Stable external label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Degraded => "degraded",
            Self::Failed => "failed",
        }
    }
    const fn tag(self) -> u8 {
        match self {
            Self::Clean => 1,
            Self::Degraded => 2,
            Self::Failed => 3,
        }
    }
}

/// Closed non-disclosing reason that a model probe produced no bounded receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeUnavailableReason {
    /// Explicit selected camera was not registered.
    CameraUnavailable,
    /// No selected ring contained an admissible source frame.
    NoAdmissibleFrames,
    /// Perception owner declined to produce a batch receipt.
    EngineUnavailable,
}
impl ProbeUnavailableReason {
    /// Stable reason label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CameraUnavailable => "camera_unavailable",
            Self::NoAdmissibleFrames => "no_admissible_frames",
            Self::EngineUnavailable => "engine_unavailable",
        }
    }
    const fn tag(self) -> u8 {
        match self {
            Self::CameraUnavailable => 1,
            Self::NoAdmissibleFrames => 2,
            Self::EngineUnavailable => 3,
        }
    }
}

/// An explicitly observed postcondition. Current state alone cannot create these receipts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlPostcondition {
    /// The exact approved parsed generation replaced the previous active manifest.
    ManifestApplied {
        /// Active generation immediately before application.
        previous: ContentDigest,
        /// Generation read back from the supervisor after application.
        active: ContentDigest,
    },
    /// The exact approved candidate was already the active generation.
    ManifestUnchanged {
        /// Identical active and approved candidate generation.
        active: ContentDigest,
    },
    /// The executing owner refused activation and retained its previous generation.
    ManifestRefused {
        /// Generation retained by the owner.
        active: ContentDigest,
        /// Parsed source generation, if source loading reached that boundary.
        candidate: Option<ContentDigest>,
        /// Closed refusal identity; no source text or filesystem diagnostics.
        reason: ManifestReloadRefusal,
    },
    /// The exact selected encoded source was read back from retained canonical custody.
    /// This is historical source custody, not a rendered image or future retention promise.
    SnapshotRetained {
        /// Original source tuple and the verified catalog/canonical import identities.
        source: SnapshotSourceReceipt,
    },
    /// The snapshot command could not obtain a snapshot. This is not successful custody.
    SnapshotUnavailable {
        /// Closed unavailability reason.
        reason: SnapshotUnavailableReason,
    },
    /// The original owner observed no active local acquisition session or sensor work
    /// and read back its canonical offline liveness record. This does not power off
    /// the physical camera or claim a future recording prohibition.
    CameraStopped {
        /// Last stream generation owned by the stopped acquisition slot.
        stream_generation: u64,
        /// True when this command found an already stopped and drained slot.
        already_stopped: bool,
        /// Exact canonical offline liveness payload observed by the owner.
        liveness_digest: ContentDigest,
        /// Commit that published that liveness payload.
        liveness_commit_sequence: u64,
    },
    /// The addressed camera was absent when the original stop command executed.
    CameraStopUnavailable,
    /// The original owner observed one active local acquisition session after starting or
    /// inspecting this camera. Continuity and physical camera readiness remain unproven.
    CameraStartConnected {
        /// Exact current stream generation read from the connected owner.
        stream_generation: u64,
        /// True when the acquisition session already existed before this command.
        already_active: bool,
        /// Exact canonical liveness row observed alongside the local driver session.
        liveness_digest: ContentDigest,
        /// Commit carrying that row; it may still report unknown or degraded coverage.
        liveness_commit_sequence: u64,
    },
    /// The original owner did not find this camera in its current manifest.
    CameraStartUnavailable,
    /// The original command entered or observed bounded reconnect backoff, but did not
    /// establish a local session. Future automatic retries do not revise this receipt.
    CameraStartPending,
    /// Original model owner processed a bounded source-backed probe batch. Detections
    /// are hypotheses, not authenticated physical event or effect authority.
    ProbeEvaluated {
        /// Original model batch receipt digest.
        batch_digest: ContentDigest,
        /// Count of admitted source frames.
        frames: u64,
        /// Count of source frames submitted through ML inference.
        inferred_frames: u64,
        /// Model detection proposal count, not ground truth.
        detections: u64,
        /// Number of decisions handed to the existing canonical commit boundary.
        decisions: u64,
    },
    /// Original request produced no admitted perception result.
    ProbeUnavailable {
        /// Structured reason explaining why the probe produced no admitted result.
        reason: ProbeUnavailableReason,
    },
    /// Original owner's verified bounded scrub observation, not proof that every pack
    /// was checked or repaired. The report digest identifies the native finding set.
    ScrubPassObserved {
        /// SHA-256 of the exact native scrub report.
        report_digest: ContentDigest,
        /// Scrubber cycle ordinal.
        cycle_number: u64,
        /// Whether the captured sweep cohort was exhausted.
        cycle_completed: bool,
        /// Verified inventory fraction in parts per million.
        verified_fraction_ppm: u32,
        /// Observed native verdict.
        verdict: ScrubObservationVerdict,
        /// Verified objects in this pass.
        verified_objects: u64,
        /// Number of attributed defects.
        findings: u64,
    },
}

impl ControlPostcondition {
    /// Owning operation; a receipt cannot be reused for another control family.
    #[must_use]
    pub const fn operation(&self) -> BoundedControlOp {
        match self {
            Self::ManifestApplied { .. }
            | Self::ManifestUnchanged { .. }
            | Self::ManifestRefused { .. } => BoundedControlOp::ReloadManifest,
            Self::SnapshotRetained { .. } | Self::SnapshotUnavailable { .. } => {
                BoundedControlOp::SnapshotCamera
            }
            Self::CameraStopped { .. } | Self::CameraStopUnavailable => {
                BoundedControlOp::StopCamera
            }
            Self::CameraStartConnected { .. }
            | Self::CameraStartUnavailable
            | Self::CameraStartPending => BoundedControlOp::StartCamera,
            Self::ScrubPassObserved { .. } => BoundedControlOp::TriggerScrub,
            Self::ProbeEvaluated { .. } | Self::ProbeUnavailable { .. } => {
                BoundedControlOp::ProbeDetect
            }
        }
    }

    /// Stable diagnostic identity of the observed postcondition.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ManifestApplied { .. } => "manifest_applied",
            Self::ManifestUnchanged { .. } => "manifest_unchanged",
            Self::ManifestRefused { .. } => "manifest_refused",
            Self::SnapshotRetained { .. } => "snapshot_retained",
            Self::SnapshotUnavailable { .. } => "snapshot_unavailable",
            Self::CameraStopped { .. } => "camera_stopped",
            Self::CameraStopUnavailable => "camera_stop_unavailable",
            Self::CameraStartConnected { .. } => "camera_start_connected",
            Self::CameraStartUnavailable => "camera_start_unavailable",
            Self::CameraStartPending => "camera_start_pending",
            Self::ScrubPassObserved { .. } => "scrub_pass_observed",
            Self::ProbeEvaluated { .. } => "probe_evaluated",
            Self::ProbeUnavailable { .. } => "probe_unavailable",
        }
    }

    /// Whether the original owner established the requested semantic postcondition.
    #[must_use]
    pub const fn is_verified_success(&self) -> bool {
        if let Self::ScrubPassObserved {
            verdict: ScrubObservationVerdict::Clean,
            cycle_completed: true,
            verified_fraction_ppm: 1_000_000,
            ..
        } = self
        {
            return true;
        }
        matches!(
            self,
            Self::ManifestApplied { .. }
                | Self::ManifestUnchanged { .. }
                | Self::SnapshotRetained { .. }
                | Self::CameraStopped { .. }
                | Self::CameraStartConnected { .. }
                | Self::ProbeEvaluated { .. }
        )
    }

    fn validate(&self) -> Result<(), ContractError> {
        match self {
            Self::ManifestApplied { previous, active } => {
                check_digest(*previous)?;
                check_digest(*active)?;
                if previous == active {
                    return Err(ContractError::InvalidIdentifier);
                }
            }
            Self::ManifestUnchanged { active } => check_digest(*active)?,
            Self::ManifestRefused {
                active,
                candidate,
                reason,
            } => {
                check_digest(*active)?;
                if let Some(candidate) = candidate {
                    check_digest(*candidate)?;
                }
                // Refusals after parsing must retain that exact candidate identity;
                // failures before parsing must not manufacture one.
                let parsed = matches!(
                    reason,
                    ManifestReloadRefusal::GenerationChanged
                        | ManifestReloadRefusal::RestartRequired
                        | ManifestReloadRefusal::PerceptionFailed
                );
                if parsed != candidate.is_some() {
                    return Err(ContractError::InvalidIdentifier);
                }
            }
            Self::SnapshotRetained { source } => source.validate()?,
            Self::SnapshotUnavailable { .. } => {}
            Self::CameraStopped {
                stream_generation,
                liveness_digest,
                liveness_commit_sequence,
                ..
            } => {
                if *stream_generation == 0 || *liveness_commit_sequence == 0 {
                    return Err(ContractError::InvalidIdentifier);
                }
                check_digest(*liveness_digest)?;
            }
            Self::CameraStopUnavailable
            | Self::CameraStartUnavailable
            | Self::CameraStartPending => {}
            Self::CameraStartConnected {
                stream_generation,
                liveness_digest,
                liveness_commit_sequence,
                ..
            } => {
                if *stream_generation == 0 || *liveness_commit_sequence == 0 {
                    return Err(ContractError::InvalidIdentifier);
                }
                check_digest(*liveness_digest)?;
            }
            Self::ProbeUnavailable { .. } => {}
            Self::ProbeEvaluated {
                batch_digest,
                frames,
                inferred_frames,
                ..
            } => {
                check_digest(*batch_digest)?;
                if *frames == 0 || *frames > 4_096 || *inferred_frames > *frames {
                    return Err(ContractError::InvalidIdentifier);
                }
            }
            Self::ScrubPassObserved {
                report_digest,
                cycle_number,
                cycle_completed,
                verified_fraction_ppm,
                verdict,
                findings,
                ..
            } => {
                check_digest(*report_digest)?;
                if *cycle_number == 0
                    || *verified_fraction_ppm > 1_000_000
                    || (*verdict == ScrubObservationVerdict::Clean
                        && (!*cycle_completed || *verified_fraction_ppm != 1_000_000))
                    || (*verdict == ScrubObservationVerdict::Failed && *findings == 0)
                {
                    return Err(ContractError::InvalidIdentifier);
                }
            }
        }
        Ok(())
    }
}

/// Immutable owner readback bound to one original command and its observation anchor.
/// A receipt describes what that owner observed then, never the deployment's current state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlOutcomeReceipt {
    /// Original durably admitted operation, never the retry correlation.
    pub operation_id: OperationId,
    /// Exact original approval.
    pub approval_digest: ContentDigest,
    /// Original exact camera scope, absent for manifest reload.
    pub target_camera_id: Option<String>,
    /// Canonical head observed with this owner postcondition; not an effect commit claim.
    pub observed_commit_sequence: u64,
    /// History root of that same anchor.
    pub observed_history_root: ContentDigest,
    /// State root of that same anchor.
    pub observed_state_root: ContentDigest,
    /// Evidence from the original operation's owner.
    pub postcondition: ControlPostcondition,
}

impl ControlOutcomeReceipt {
    /// Validates bounded fields and the exact requested operation, target and approval.
    pub fn validate_for(
        &self,
        operation_id: &OperationId,
        operation: BoundedControlOp,
        target: Option<&str>,
        approval: ContentDigest,
    ) -> Result<(), ContractError> {
        self.validate()?;
        if &self.operation_id != operation_id
            || self.postcondition.operation() != operation
            || self.target_camera_id.as_deref() != target
            || self.approval_digest != approval
        {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(())
    }

    /// Rejects malformed receipts before serialization or publication.
    pub fn validate(&self) -> Result<(), ContractError> {
        check_digest(self.approval_digest)?;
        check_digest(self.observed_history_root)?;
        check_digest(self.observed_state_root)?;
        self.postcondition.validate()?;
        if let ControlPostcondition::SnapshotRetained { source } = &self.postcondition
            && (self.target_camera_id.as_deref() != Some(source.sensor_id.as_str())
                || source.import_commit_sequence > self.observed_commit_sequence)
        {
            return Err(ContractError::InvalidIdentifier);
        }
        if let ControlPostcondition::CameraStopped {
            liveness_commit_sequence,
            ..
        }
        | ControlPostcondition::CameraStartConnected {
            liveness_commit_sequence,
            ..
        } = &self.postcondition
            && *liveness_commit_sequence > self.observed_commit_sequence
        {
            return Err(ContractError::InvalidIdentifier);
        }
        if matches!(
            self.postcondition,
            ControlPostcondition::CameraStopped { .. }
                | ControlPostcondition::CameraStopUnavailable
                | ControlPostcondition::CameraStartConnected { .. }
                | ControlPostcondition::CameraStartUnavailable
                | ControlPostcondition::CameraStartPending
        ) && self
            .target_camera_id
            .as_deref()
            .filter(|target| *target != crate::DAEMON_STOP_TARGET)
            .and_then(|target| fss_core::SensorId::parse(target).ok())
            .is_none()
        {
            return Err(ContractError::InvalidIdentifier);
        }
        if (self.postcondition.operation() != BoundedControlOp::ProbeDetect
            && self.postcondition.operation().requires_camera_id()
                != self.target_camera_id.is_some())
            || self.target_camera_id.as_deref().is_some_and(|target| {
                target.is_empty()
                    || target.len() > MAX_CAMERA_ID_BYTES
                    || target.bytes().any(|b| b.is_ascii_control())
            })
        {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(())
    }

    /// Domain-separated identity of the complete historical observation.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        self.canonical_digest(CONTROL_OUTCOME_DIGEST_DOMAIN)
    }

    /// Whether this receipt proves the requested result under its owner's stated contract.
    #[must_use]
    pub const fn is_verified_success(&self) -> bool {
        self.postcondition.is_verified_success()
    }

    /// Stable postcondition spelling.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        self.postcondition.as_str()
    }

    /// Bounded JSON projection with no untyped diagnostics or source bytes.
    #[must_use]
    pub fn to_json(&self) -> String {
        let detail = match &self.postcondition {
            ControlPostcondition::ManifestApplied { previous, active } => format!(
                "\"previous\":\"{}\",\"active\":\"{}\"",
                previous.to_text(),
                active.to_text()
            ),
            ControlPostcondition::ManifestUnchanged { active } => {
                format!("\"active\":\"{}\"", active.to_text())
            }
            ControlPostcondition::ManifestRefused {
                active,
                candidate,
                reason,
            } => format!(
                "\"active\":\"{}\",\"candidate\":{},\"reason\":\"{}\"",
                active.to_text(),
                candidate.map_or_else(|| "null".to_owned(), |d| format!("\"{}\"", d.to_text())),
                reason.as_str()
            ),
            ControlPostcondition::SnapshotRetained { source } => {
                format!("\"source\":{}", source.to_json())
            }
            ControlPostcondition::SnapshotUnavailable { reason } => {
                format!("\"reason\":\"{}\"", reason.as_str())
            }
            ControlPostcondition::CameraStopped {
                stream_generation,
                already_stopped,
                liveness_digest,
                liveness_commit_sequence,
            } => {
                format!(
                    "\"stream_generation\":{stream_generation},\"already_stopped\":{already_stopped},\"liveness_digest\":\"{}\",\"liveness_commit_sequence\":{liveness_commit_sequence}",
                    liveness_digest.to_text()
                )
            }
            ControlPostcondition::CameraStopUnavailable
            | ControlPostcondition::CameraStartUnavailable => {
                "\"reason\":\"camera_unavailable\"".to_owned()
            }
            ControlPostcondition::CameraStartPending => {
                "\"reason\":\"reconnect_not_established\"".to_owned()
            }
            ControlPostcondition::ProbeUnavailable { reason } => {
                format!("\"reason\":\"{}\"", reason.as_str())
            }
            ControlPostcondition::ProbeEvaluated {
                batch_digest,
                frames,
                inferred_frames,
                detections,
                decisions,
            } => format!(
                "\"batch_digest\":\"{}\",\"frames\":{frames},\"inferred_frames\":{inferred_frames},\"detections\":{detections},\"decisions\":{decisions},\"physical_event_verified\":false",
                batch_digest.to_text()
            ),
            ControlPostcondition::ScrubPassObserved {
                report_digest,
                cycle_number,
                cycle_completed,
                verified_fraction_ppm,
                verdict,
                verified_objects,
                findings,
            } => format!(
                "\"report_digest\":\"{}\",\"cycle_number\":{cycle_number},\"cycle_completed\":{cycle_completed},\"verified_fraction_ppm\":{verified_fraction_ppm},\"verdict\":\"{}\",\"verified_objects\":{verified_objects},\"findings\":{findings}",
                report_digest.to_text(),
                verdict.as_str()
            ),
            ControlPostcondition::CameraStartConnected {
                stream_generation,
                already_active,
                liveness_digest,
                liveness_commit_sequence,
            } => format!(
                "\"stream_generation\":{stream_generation},\"already_active\":{already_active},\"liveness_digest\":\"{}\",\"liveness_commit_sequence\":{liveness_commit_sequence},\"continuity_verified\":false",
                liveness_digest.to_text()
            ),
        };
        format!(
            concat!(
                "{{\"schema\":\"fss.daemon_control_outcome.v1\",\"operation_id\":{},",
                "\"approval_digest\":\"{}\",\"target_camera_id\":{},",
                "\"observed_commit_sequence\":{},\"observed_history_root\":\"{}\",",
                "\"observed_state_root\":\"{}\",\"postcondition\":{{\"kind\":\"{}\",{}}}}}"
            ),
            json_string(self.operation_id.as_str()),
            self.approval_digest.to_text(),
            self.target_camera_id
                .as_deref()
                .map_or_else(|| "null".to_owned(), json_string),
            self.observed_commit_sequence,
            self.observed_history_root.to_text(),
            self.observed_state_root.to_text(),
            self.as_str(),
            detail
        )
    }
}

impl CanonicalEncode for ControlOutcomeReceipt {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(CONTROL_OUTCOME_DIGEST_DOMAIN);
        self.operation_id.encode_canonical(encoder);
        encoder.digest(self.approval_digest);
        encoder.bool(self.target_camera_id.is_some());
        if let Some(target) = &self.target_camera_id {
            encoder.text(target);
        }
        encoder.u64(self.observed_commit_sequence);
        encoder.digest(self.observed_history_root);
        encoder.digest(self.observed_state_root);
        match &self.postcondition {
            ControlPostcondition::ManifestApplied { previous, active } => {
                encoder.tag(1);
                encoder.digest(*previous);
                encoder.digest(*active);
            }
            ControlPostcondition::ManifestUnchanged { active } => {
                encoder.tag(2);
                encoder.digest(*active);
            }
            ControlPostcondition::ManifestRefused {
                active,
                candidate,
                reason,
            } => {
                encoder.tag(3);
                encoder.digest(*active);
                encoder.bool(candidate.is_some());
                if let Some(candidate) = candidate {
                    encoder.digest(*candidate);
                }
                encoder.tag(match reason {
                    ManifestReloadRefusal::OwnerUnavailable => 1,
                    ManifestReloadRefusal::SourceUnavailable => 2,
                    ManifestReloadRefusal::InvalidSource => 3,
                    ManifestReloadRefusal::GenerationChanged => 4,
                    ManifestReloadRefusal::RestartRequired => 5,
                    ManifestReloadRefusal::PerceptionFailed => 6,
                });
            }
            ControlPostcondition::SnapshotRetained { source } => {
                encoder.tag(5);
                source.encode_canonical(encoder);
            }
            ControlPostcondition::SnapshotUnavailable { reason } => {
                encoder.tag(4);
                encoder.tag(match reason {
                    SnapshotUnavailableReason::CameraUnavailable => 1,
                    SnapshotUnavailableReason::NoBufferedFrame => 2,
                    SnapshotUnavailableReason::RetentionBlocked => 3,
                });
            }
            ControlPostcondition::CameraStopped {
                stream_generation,
                already_stopped,
                liveness_digest,
                liveness_commit_sequence,
            } => {
                encoder.tag(6);
                encoder.u64(*stream_generation);
                encoder.bool(*already_stopped);
                encoder.digest(*liveness_digest);
                encoder.u64(*liveness_commit_sequence);
            }
            ControlPostcondition::CameraStopUnavailable => encoder.tag(7),
            ControlPostcondition::CameraStartConnected {
                stream_generation,
                already_active,
                liveness_digest,
                liveness_commit_sequence,
            } => {
                encoder.tag(8);
                encoder.u64(*stream_generation);
                encoder.bool(*already_active);
                encoder.digest(*liveness_digest);
                encoder.u64(*liveness_commit_sequence);
            }
            ControlPostcondition::CameraStartUnavailable => encoder.tag(9),
            ControlPostcondition::CameraStartPending => encoder.tag(10),
            ControlPostcondition::ProbeEvaluated {
                batch_digest,
                frames,
                inferred_frames,
                detections,
                decisions,
            } => {
                encoder.tag(12);
                encoder.digest(*batch_digest);
                encoder.u64(*frames);
                encoder.u64(*inferred_frames);
                encoder.u64(*detections);
                encoder.u64(*decisions);
            }
            ControlPostcondition::ProbeUnavailable { reason } => {
                encoder.tag(13);
                encoder.tag(reason.tag());
            }
            ControlPostcondition::ScrubPassObserved {
                report_digest,
                cycle_number,
                cycle_completed,
                verified_fraction_ppm,
                verdict,
                verified_objects,
                findings,
            } => {
                encoder.tag(11);
                encoder.digest(*report_digest);
                encoder.u64(*cycle_number);
                encoder.bool(*cycle_completed);
                encoder.u32(*verified_fraction_ppm);
                encoder.tag(verdict.tag());
                encoder.u64(*verified_objects);
                encoder.u64(*findings);
            }
        }
    }

    fn try_canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        self.validate()?;
        let mut encoder = CanonicalEncoder::new();
        self.encode_canonical(&mut encoder);
        encoder.finish_checked()
    }
}

impl CanonicalDecode for ControlOutcomeReceipt {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        if decoder.text()? != CONTROL_OUTCOME_DIGEST_DOMAIN {
            return Err(ContractError::InvalidIdentifier);
        }
        let operation_id = OperationId::decode_canonical(decoder)?;
        let approval_digest = decoder.digest()?;
        let target_camera_id = if decoder.bool()? {
            let target = decoder.text()?;
            if target.len() > MAX_CAMERA_ID_BYTES {
                return Err(ContractError::InvalidIdentifier);
            }
            Some(target.to_owned())
        } else {
            None
        };
        let observed_commit_sequence = decoder.u64()?;
        let observed_history_root = decoder.digest()?;
        let observed_state_root = decoder.digest()?;
        let postcondition = match decoder.tag()? {
            1 => ControlPostcondition::ManifestApplied {
                previous: decoder.digest()?,
                active: decoder.digest()?,
            },
            2 => ControlPostcondition::ManifestUnchanged {
                active: decoder.digest()?,
            },
            3 => {
                let active = decoder.digest()?;
                let candidate = if decoder.bool()? {
                    Some(decoder.digest()?)
                } else {
                    None
                };
                let reason = match decoder.tag()? {
                    1 => ManifestReloadRefusal::OwnerUnavailable,
                    2 => ManifestReloadRefusal::SourceUnavailable,
                    3 => ManifestReloadRefusal::InvalidSource,
                    4 => ManifestReloadRefusal::GenerationChanged,
                    5 => ManifestReloadRefusal::RestartRequired,
                    6 => ManifestReloadRefusal::PerceptionFailed,
                    _ => return Err(ContractError::InvalidIdentifier),
                };
                ControlPostcondition::ManifestRefused {
                    active,
                    candidate,
                    reason,
                }
            }
            5 => ControlPostcondition::SnapshotRetained {
                source: SnapshotSourceReceipt::decode_canonical(decoder)?,
            },
            4 => ControlPostcondition::SnapshotUnavailable {
                reason: match decoder.tag()? {
                    1 => SnapshotUnavailableReason::CameraUnavailable,
                    2 => SnapshotUnavailableReason::NoBufferedFrame,
                    3 => SnapshotUnavailableReason::RetentionBlocked,
                    _ => return Err(ContractError::InvalidIdentifier),
                },
            },
            6 => ControlPostcondition::CameraStopped {
                stream_generation: decoder.u64()?,
                already_stopped: decoder.bool()?,
                liveness_digest: decoder.digest()?,
                liveness_commit_sequence: decoder.u64()?,
            },
            7 => ControlPostcondition::CameraStopUnavailable,
            8 => ControlPostcondition::CameraStartConnected {
                stream_generation: decoder.u64()?,
                already_active: decoder.bool()?,
                liveness_digest: decoder.digest()?,
                liveness_commit_sequence: decoder.u64()?,
            },
            9 => ControlPostcondition::CameraStartUnavailable,
            10 => ControlPostcondition::CameraStartPending,
            12 => ControlPostcondition::ProbeEvaluated {
                batch_digest: decoder.digest()?,
                frames: decoder.u64()?,
                inferred_frames: decoder.u64()?,
                detections: decoder.u64()?,
                decisions: decoder.u64()?,
            },
            13 => ControlPostcondition::ProbeUnavailable {
                reason: match decoder.tag()? {
                    1 => ProbeUnavailableReason::CameraUnavailable,
                    2 => ProbeUnavailableReason::NoAdmissibleFrames,
                    3 => ProbeUnavailableReason::EngineUnavailable,
                    _ => return Err(ContractError::InvalidIdentifier),
                },
            },
            11 => {
                let report_digest = decoder.digest()?;
                let cycle_number = decoder.u64()?;
                let cycle_completed = decoder.bool()?;
                let verified_fraction_ppm = decoder.u32()?;
                let verdict = match decoder.tag()? {
                    1 => ScrubObservationVerdict::Clean,
                    2 => ScrubObservationVerdict::Degraded,
                    3 => ScrubObservationVerdict::Failed,
                    _ => return Err(ContractError::InvalidIdentifier),
                };
                ControlPostcondition::ScrubPassObserved {
                    report_digest,
                    cycle_number,
                    cycle_completed,
                    verified_fraction_ppm,
                    verdict,
                    verified_objects: decoder.u64()?,
                    findings: decoder.u64()?,
                }
            }
            _ => return Err(ContractError::InvalidIdentifier),
        };
        let result = Self {
            operation_id,
            approval_digest,
            target_camera_id,
            observed_commit_sequence,
            observed_history_root,
            observed_state_root,
            postcondition,
        };
        result.validate()?;
        Ok(result)
    }
}

fn check_digest(digest: ContentDigest) -> Result<(), ContractError> {
    if digest.algorithm() != DigestAlgorithm::Sha256
        || digest.is_laboratory()
        || digest.bytes() == [0; 32]
    {
        return Err(ContractError::InvalidDigest);
    }
    Ok(())
}

fn json_string(value: &str) -> String {
    let mut out = String::new();
    crate::trace::push_json_string(&mut out, value);
    out
}
