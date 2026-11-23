#![forbid(unsafe_code)]
//! Generation-leased bounded media probing with stale-generation refusal and provenance guards (FSS-053).
//!
//! A [`SourceGenerationLease`] binds a probe invocation to one non-zero stream/source generation,
//! an explicit byte ceiling, and an optional pinned SHA-256 prefix digest. The current generation
//! is verified both before inspecting source bytes and after probing completes, so a generation
//! rotation or rollback during inspection fails closed with [`ProbeLeaseError::StaleGeneration`].
//!
//! Probed results carry the exact SHA-256 digest of the inspected prefix and expose
//! `may_claim_source_evidence() == false` (INV-010): bounded header/parameter probing is derived
//! metadata and never inherits retained source-evidence custody.

use core::fmt;

use fss_core::identity::MediaKind;
use fss_core::{ContentDigest, DigestAlgorithm, Generation};

use super::parameters::{ParameterError, ParameterLimits, VideoParameters, probe_parameters};
use super::{ContainerKind, MAX_PROBE_BYTES, ProbeLimits, ProbeOutcome, probe};

/// Caller-supplied generation lease binding a probe to one immutable source generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceGenerationLease {
    stream_generation: Generation,
    max_bytes: usize,
    expected_prefix_digest: Option<ContentDigest>,
}

impl SourceGenerationLease {
    /// Constructs a validated generation lease without silently clamping or widening bounds.
    ///
    /// Refuses zero generations, `max_bytes` outside `1..=MAX_PROBE_BYTES`, and any
    /// non-SHA-256, all-zero, or laboratory-quarantined expected prefix digest.
    ///
    /// # Errors
    /// Returns [`ProbeLeaseError::InvalidLease`] if `stream_generation` is zero, `max_bytes`
    /// is outside `1..=MAX_PROBE_BYTES`, or `expected_prefix_digest` is non-SHA-256, all-zero,
    /// or laboratory-quarantined.
    pub fn new(
        stream_generation: Generation,
        max_bytes: usize,
        expected_prefix_digest: Option<ContentDigest>,
    ) -> Result<Self, ProbeLeaseError> {
        if stream_generation.0 == 0 || !(1..=MAX_PROBE_BYTES).contains(&max_bytes) {
            return Err(ProbeLeaseError::InvalidLease);
        }
        if let Some(digest) = expected_prefix_digest
            && (digest.algorithm() != DigestAlgorithm::Sha256
                || digest.is_laboratory()
                || digest.bytes() == [0u8; 32])
        {
            return Err(ProbeLeaseError::InvalidLease);
        }
        Ok(Self {
            stream_generation,
            max_bytes,
            expected_prefix_digest,
        })
    }

    /// Non-zero stream generation pinned by this lease.
    #[must_use]
    pub const fn stream_generation(&self) -> Generation {
        self.stream_generation
    }

    /// Maximum prefix bytes this lease permits a probe to inspect.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Optional independently pinned SHA-256 digest of the exact inspected prefix window.
    #[must_use]
    pub const fn expected_prefix_digest(&self) -> Option<ContentDigest> {
        self.expected_prefix_digest
    }
}

/// Non-identified family probe refusal wrapped by [`ProbeLeaseError::Family`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeFamilyRefusal {
    /// Available prefix or byte allowance is shorter than the recognizer requires.
    Insufficient {
        /// Minimum prefix bytes required to decide.
        needed: usize,
    },
    /// Mutually exclusive container signatures appeared in the head.
    Contradictory,
    /// No recognized container signature matched.
    Unsupported,
}

/// Typed fail-closed refusal for generation-leased media probing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeLeaseError {
    /// Lease generation, byte bound, or pinned digest failed validation.
    InvalidLease,
    /// Caller's active generation differed from the leased generation before or after probing.
    StaleGeneration {
        /// Generation pinned by the lease.
        leased: Generation,
        /// Active generation observed from the caller.
        current: Generation,
    },
    /// Observed inspected prefix bytes did not match the lease's pinned digest.
    PrefixDigestMismatch {
        /// Pinned expected digest.
        expected: ContentDigest,
        /// Actual SHA-256 digest over the bounded prefix window.
        actual: ContentDigest,
    },
    /// Caller limits attempted to widen authority beyond the lease's byte bound.
    LeaseLimitExceeded {
        /// Maximum bytes permitted by the lease.
        lease_max_bytes: usize,
        /// Maximum bytes requested by the caller.
        requested_max_bytes: usize,
    },
    /// Family probe did not identify one unique supported container.
    Family(ProbeFamilyRefusal),
    /// Parameter probe refused the bounded prefix.
    Parameter(ParameterError),
}

impl fmt::Display for ProbeLeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLease => f.write_str("invalid media probe generation lease"),
            Self::StaleGeneration { leased, current } => write!(
                f,
                "stale media probe generation: leased {}, current {}",
                leased.0, current.0
            ),
            Self::PrefixDigestMismatch { expected, actual } => write!(
                f,
                "media probe prefix digest mismatch: expected {expected}, actual {actual}"
            ),
            Self::LeaseLimitExceeded {
                lease_max_bytes,
                requested_max_bytes,
            } => write!(
                f,
                "media probe limit {requested_max_bytes} exceeds lease bound {lease_max_bytes}"
            ),
            Self::Family(refusal) => write!(f, "leased family probe refusal: {refusal:?}"),
            Self::Parameter(error) => write!(f, "leased parameter probe refusal: {error}"),
        }
    }
}

impl std::error::Error for ProbeLeaseError {}

/// Generation-leased container-family probe result with explicit derived-metadata provenance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeasedFamilyProbe<'a> {
    stream_generation: Generation,
    container: ContainerKind,
    media: MediaKind,
    brand: Option<&'a [u8]>,
    inspected_bytes: usize,
    prefix_digest: ContentDigest,
}

impl<'a> LeasedFamilyProbe<'a> {
    /// Verified stream generation under which this probe completed.
    #[must_use]
    pub const fn stream_generation(&self) -> Generation {
        self.stream_generation
    }

    /// Identified container family.
    #[must_use]
    pub const fn container(&self) -> ContainerKind {
        self.container
    }

    /// Payload media domain implied by the container family.
    #[must_use]
    pub const fn media(&self) -> MediaKind {
        self.media
    }

    /// Verbatim ISO-BMFF major brand when present.
    #[must_use]
    pub const fn brand(&self) -> Option<&'a [u8]> {
        self.brand
    }

    /// Exact number of prefix bytes admitted into the bounded probe window.
    #[must_use]
    pub const fn inspected_bytes(&self) -> usize {
        self.inspected_bytes
    }

    /// SHA-256 digest of the exact bounded prefix window inspected.
    #[must_use]
    pub const fn prefix_digest(&self) -> ContentDigest {
        self.prefix_digest
    }

    /// Constitutional hard gate (INV-010): probed metadata never inherits source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }
}

/// Generation-leased video parameter probe result with borrowed source spans and provenance guard.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeasedVideoParameters<'a> {
    stream_generation: Generation,
    parameters: VideoParameters<'a>,
    prefix_digest: ContentDigest,
}

impl<'a> LeasedVideoParameters<'a> {
    /// Verified stream generation under which this parameter probe completed.
    #[must_use]
    pub const fn stream_generation(&self) -> Generation {
        self.stream_generation
    }

    /// Extracted configuration-prefix metadata and borrowed original parameter spans.
    #[must_use]
    pub const fn parameters(&self) -> &VideoParameters<'a> {
        &self.parameters
    }

    /// SHA-256 digest of the exact inspected prefix (`&head[..parameters.inspected_bytes]`).
    #[must_use]
    pub const fn prefix_digest(&self) -> ContentDigest {
        self.prefix_digest
    }

    /// Constitutional hard gate (INV-010): probed parameters never inherit source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }
}

fn check_generation(
    leased: Generation,
    current_generation: &mut impl FnMut() -> Generation,
) -> Result<(), ProbeLeaseError> {
    let current = current_generation();
    if current != leased {
        return Err(ProbeLeaseError::StaleGeneration { leased, current });
    }
    Ok(())
}

/// Performs a bounded container-family probe under an explicit [`SourceGenerationLease`].
///
/// Refuses stale/rotated generations before and after inspection, refuses caller limits wider
/// than the lease bound, and refuses any prefix mismatch against `expected_prefix_digest`.
pub fn probe_leased_family<'a>(
    head: &'a [u8],
    lease: &SourceGenerationLease,
    mut current_generation: impl FnMut() -> Generation,
    limits: &ProbeLimits,
) -> Result<LeasedFamilyProbe<'a>, ProbeLeaseError> {
    // Re-validate lease invariants defensively.
    SourceGenerationLease::new(
        lease.stream_generation,
        lease.max_bytes,
        lease.expected_prefix_digest,
    )?;
    if limits.max_bytes == 0 || limits.max_bytes > MAX_PROBE_BYTES {
        return Err(ProbeLeaseError::InvalidLease);
    }
    if limits.max_bytes > lease.max_bytes {
        return Err(ProbeLeaseError::LeaseLimitExceeded {
            lease_max_bytes: lease.max_bytes,
            requested_max_bytes: limits.max_bytes,
        });
    }
    check_generation(lease.stream_generation, &mut current_generation)?;

    let effective_limit = limits.max_bytes;
    let window = &head[..head.len().min(effective_limit)];
    let actual_digest = ContentDigest::sha256(window);
    if let Some(expected) = lease.expected_prefix_digest
        && actual_digest != expected
    {
        return Err(ProbeLeaseError::PrefixDigestMismatch {
            expected,
            actual: actual_digest,
        });
    }

    let outcome = probe(
        window,
        &ProbeLimits {
            max_bytes: effective_limit,
        },
    );
    check_generation(lease.stream_generation, &mut current_generation)?;

    match outcome {
        ProbeOutcome::Identified {
            container,
            media,
            brand,
        } => Ok(LeasedFamilyProbe {
            stream_generation: lease.stream_generation,
            container,
            media,
            brand,
            inspected_bytes: window.len(),
            prefix_digest: actual_digest,
        }),
        ProbeOutcome::Insufficient { needed } => {
            Err(ProbeLeaseError::Family(ProbeFamilyRefusal::Insufficient {
                needed,
            }))
        }
        ProbeOutcome::Contradictory => {
            Err(ProbeLeaseError::Family(ProbeFamilyRefusal::Contradictory))
        }
        ProbeOutcome::Unsupported => Err(ProbeLeaseError::Family(ProbeFamilyRefusal::Unsupported)),
    }
}

/// Performs a bounded initialization-parameter probe under an explicit [`SourceGenerationLease`].
///
/// Enforces generation match on entry and again after native parameter parsing completes,
/// refuses caller byte limits exceeding the lease ceiling, checks `expected_prefix_digest`
/// against the exact admitted window when pinned, and preserves caller cancellation checkpoints.
pub fn probe_leased_parameters<'a>(
    head: &'a [u8],
    lease: &SourceGenerationLease,
    mut current_generation: impl FnMut() -> Generation,
    end_of_source: bool,
    limits: ParameterLimits,
    mut cancelled: impl FnMut() -> bool,
) -> Result<LeasedVideoParameters<'a>, ProbeLeaseError> {
    SourceGenerationLease::new(
        lease.stream_generation,
        lease.max_bytes,
        lease.expected_prefix_digest,
    )?;
    limits.validate().map_err(ProbeLeaseError::Parameter)?;
    if limits.max_bytes > lease.max_bytes {
        return Err(ProbeLeaseError::LeaseLimitExceeded {
            lease_max_bytes: lease.max_bytes,
            requested_max_bytes: limits.max_bytes,
        });
    }
    check_generation(lease.stream_generation, &mut current_generation)?;
    if cancelled() {
        return Err(ProbeLeaseError::Parameter(ParameterError::Cancelled));
    }

    let window = &head[..head.len().min(limits.max_bytes)];
    if let Some(expected) = lease.expected_prefix_digest {
        let actual = ContentDigest::sha256(window);
        if actual != expected {
            return Err(ProbeLeaseError::PrefixDigestMismatch { expected, actual });
        }
    }

    let parameters = probe_parameters(head, end_of_source, limits, &mut cancelled)
        .map_err(ProbeLeaseError::Parameter)?;
    check_generation(lease.stream_generation, &mut current_generation)?;
    if cancelled() {
        return Err(ProbeLeaseError::Parameter(ParameterError::Cancelled));
    }
    if parameters.inspected_bytes > limits.max_bytes {
        return Err(ProbeLeaseError::Parameter(ParameterError::Limit));
    }

    let inspected_slice = head
        .get(..parameters.inspected_bytes)
        .ok_or(ProbeLeaseError::Parameter(ParameterError::Malformed))?;
    let prefix_digest = ContentDigest::sha256(inspected_slice);

    Ok(LeasedVideoParameters {
        stream_generation: lease.stream_generation,
        parameters,
        prefix_digest,
    })
}
