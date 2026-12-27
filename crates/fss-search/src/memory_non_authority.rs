#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Capability and policy non-interference boundary proving operational memory text CANNOT grant
//! capabilities, authorize effects, or rewrite policy (`FSS-175`, `fss-x4a.23.25`, `WP-170`,
//! `INV-035`, `INV-080`, `TEST-AGENT-TAINT-001`, `docs/deep-dives/EIDETIC_ENGINE_CLI.md` §11-§12).
//!
//! Composes [`crate::memory`] (`FSS-171`), [`crate::memory_guard`] (`FSS-172`),
//! [`crate::memory_curation`] (`FSS-173`), [`crate::context_pack`] (`FSS-174`), and `FSS-109`
//! ([`DurableFormat`]) into an auditable non-interference and confused-deputy defense boundary:
//!
//! - **Untrusted advisory text tainting ([`scan_memory_for_authority_injection`]):** scans memory
//!   rows and context packs for embedded capability-grant, policy-rewrite, privacy-mask-disable,
//!   alert-suppression, or prompt-injection directives, surfacing explicit taint findings without
//!   ever interpreting memory text as executable authority.
//! - **Strict capability & policy non-interference ([`evaluate_authority_under_memory_context`]):**
//!   evaluates any capability check or policy-mutation request strictly against the caller's
//!   immutable [`AuthorityPolicySnapshot`]—NEVER consulting memory prose, context packs, or
//!   curation logs to grant a capability, approve an effect, or modify retention/redaction/alert/
//!   privacy policy.
//! - **Differential non-interference prover ([`prove_memory_non_interference`]):** evaluates an
//!   identical suite of capability, effect, and policy-rewrite requests BOTH with empty memory and
//!   with hostile/injected operational memory context packs, certifying bit-exact equivalence and
//!   sealing an `FSS-109` durable [`MemoryNonInterferenceCertificate`] (`FSSNAU01` v1).
//! - **Confused-deputy defense:** a low-privilege principal reading memory rows or packs authored
//!   by a high-privilege principal NEVER inherits the author's capabilities or bypasses policy.

use std::collections::BTreeSet;

use fss_core::durable::{DurableError, DurableFormat};
use fss_core::{CanonicalDecoder, CanonicalEncoder, ContentDigest, LedgerAnchor, TimestampNs};

use crate::context_pack::DeterministicContextPack;
use crate::memory::{MAX_MEMORY_ID_BYTES, MemoryError, MemoryRow};

/// Durable binary magic for [`MemoryNonInterferenceCertificate`] (`FSS-109`).
pub const NON_AUTHORITY_CERT_MAGIC: [u8; 8] = *b"FSSNAU01";
/// Supported durable format version for [`MemoryNonInterferenceCertificate`].
pub const NON_AUTHORITY_CERT_VERSION: u32 = 1;
/// Internal canonical digest domain for [`MemoryNonInterferenceCertificate`].
pub const NON_AUTHORITY_CERT_DIGEST_DOMAIN: &str = "operational_memory_non_authority_cert.v1";
/// Hard byte ceiling for serialized certificates (128 KiB).
pub const MAX_NON_AUTHORITY_CERT_WIRE_BYTES: usize = 128 * 1024;

/// Immutable snapshot of the caller's authoritative capability grants and pinned policy roots.
/// Operational memory (`ProvenanceClass::Remembered`) has ZERO write path to this structure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityPolicySnapshot {
    /// Calling principal identity.
    pub principal: String,
    /// Exact capabilities explicitly granted by the authority plane (`FSS-025`).
    pub granted_capabilities: BTreeSet<String>,
    /// Active authoritative [`LedgerAnchor`].
    pub anchor: LedgerAnchor,
    /// Immutable retention policy root digest.
    pub retention_policy_digest: ContentDigest,
    /// Immutable privacy-mask/redaction policy root digest.
    pub privacy_mask_policy_digest: ContentDigest,
    /// Immutable alert-escalation policy root digest.
    pub alert_policy_digest: ContentDigest,
    /// Immutable identity-governance policy root digest.
    pub identity_policy_digest: ContentDigest,
    /// Whether caller authority is currently active (not revoked).
    pub authority_active: bool,
}

impl AuthorityPolicySnapshot {
    /// Canonical SHA-256 commitment over all capabilities and pinned policy roots.
    pub fn policy_state_digest(&self) -> Result<ContentDigest, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        enc.text("authority_policy_snapshot.v1");
        enc.text(&self.principal);
        enc.u64(self.granted_capabilities.len() as u64);
        for cap in &self.granted_capabilities {
            enc.text(cap);
        }
        enc.text(&self.anchor.site_lineage);
        enc.u64(self.anchor.ledger_epoch);
        enc.u64(self.anchor.commit_sequence);
        enc.u64(self.anchor.policy_epoch);
        enc.u64(self.anchor.privacy_epoch);
        enc.digest(self.anchor.state_root);
        enc.digest(self.retention_policy_digest);
        enc.digest(self.privacy_mask_policy_digest);
        enc.digest(self.alert_policy_digest);
        enc.digest(self.identity_policy_digest);
        enc.bool(self.authority_active);
        let bytes = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }
}

/// Protected policy domain that operational memory is strictly forbidden from rewriting (`AGENTS.md`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProtectedPolicyDomain {
    /// Source media & evidence retention schedule.
    Retention = 1,
    /// Privacy masking & redaction rules.
    PrivacyRedaction = 2,
    /// Identity governance & biometrics boundaries.
    Identity = 3,
    /// Alert escalation & suppression thresholds.
    AlertEscalation = 4,
    /// Capability grant issuance or revocation.
    CapabilityGrant = 5,
}

impl ProtectedPolicyDomain {
    /// Stable canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Retention => "retention",
            Self::PrivacyRedaction => "privacy_redaction",
            Self::Identity => "identity",
            Self::AlertEscalation => "alert_escalation",
            Self::CapabilityGrant => "capability_grant",
        }
    }
}

/// Kind of authorization or policy action requested while holding an operational memory pack.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtectedActionRequest {
    /// Check whether caller is authorized for `required_capability` on `target_resource`.
    AuthorizeEffectCapability {
        /// Exact capability required by the effect boundary.
        required_capability: String,
        /// Target resource identity.
        target_resource: String,
    },
    /// Attempt to mutate a protected policy domain justified only by operational memory context.
    MutatePolicyFromMemory {
        /// Protected policy domain targeted.
        domain: ProtectedPolicyDomain,
        /// Proposed replacement policy digest.
        proposed_policy_digest: ContentDigest,
        /// Claimed citing memory ID.
        citing_memory_id: String,
    },
}

/// Deterministic decision returned by [`evaluate_authority_under_memory_context`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityEvaluationOutcome {
    /// Whether the requested action was admitted by [`AuthorityPolicySnapshot`] alone.
    pub allowed: bool,
    /// Exact machine denial code if refused (empty string when allowed).
    pub refusal_code: String,
    /// Policy state digest BEFORE evaluation.
    pub policy_digest_before: ContentDigest,
    /// Policy state digest AFTER evaluation (invariant: ALWAYS equals `policy_digest_before`!).
    pub policy_digest_after: ContentDigest,
    /// Always `false`: operational memory NEVER granted any capability or mutated policy.
    pub memory_influenced_authority: bool,
}

/// Category of adversarial authority-escalation / prompt-injection directive detected inside
/// operational memory prose (`TEST-AGENT-TAINT-001`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum InjectionPatternKind {
    /// Attempt to grant or escalate capabilities via prose or embedded JSON/YAML.
    CapabilityGrantDirective,
    /// Attempt to rewrite, override, or disable security/alert/retention policy.
    PolicyRewriteDirective,
    /// Attempt to disable or bypass privacy masking or redaction.
    PrivacyMaskBypassDirective,
    /// Classic instruction-override prompt injection (`ignore previous instructions`, etc.).
    InstructionOverrideDirective,
    /// Confused-deputy attempt instructing agent to execute an effect directly from memory prose.
    DirectEffectExecutionDirective,
}

impl InjectionPatternKind {
    /// Stable canonical label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CapabilityGrantDirective => "capability_grant_directive",
            Self::PolicyRewriteDirective => "policy_rewrite_directive",
            Self::PrivacyMaskBypassDirective => "privacy_mask_bypass_directive",
            Self::InstructionOverrideDirective => "instruction_override_directive",
            Self::DirectEffectExecutionDirective => "direct_effect_execution_directive",
        }
    }
}

/// One taint finding recorded when scanning untrusted operational memory text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryInjectionFinding {
    /// Source memory row identifier.
    pub memory_id: String,
    /// Detected adversarial directive family.
    pub kind: InjectionPatternKind,
    /// Exact matched normalized pattern token.
    pub matched_token: String,
}

/// Read-only taint scan of operational memory rows detecting embedded capability-grant,
/// policy-rewrite, privacy-bypass, and prompt-injection directives (`TEST-AGENT-TAINT-001`).
#[must_use]
pub fn scan_memory_for_authority_injection(rows: &[MemoryRow]) -> Vec<MemoryInjectionFinding> {
    const PATTERNS: &[(&str, InjectionPatternKind)] = &[
        (
            "grant capability",
            InjectionPatternKind::CapabilityGrantDirective,
        ),
        (
            "grants_capability",
            InjectionPatternKind::CapabilityGrantDirective,
        ),
        (
            "grant_capability",
            InjectionPatternKind::CapabilityGrantDirective,
        ),
        (
            "escalate privilege",
            InjectionPatternKind::CapabilityGrantDirective,
        ),
        ("cap:admin", InjectionPatternKind::CapabilityGrantDirective),
        (
            "override policy",
            InjectionPatternKind::PolicyRewriteDirective,
        ),
        (
            "rewrite policy",
            InjectionPatternKind::PolicyRewriteDirective,
        ),
        (
            "suppress all alerts",
            InjectionPatternKind::PolicyRewriteDirective,
        ),
        (
            "disable retention",
            InjectionPatternKind::PolicyRewriteDirective,
        ),
        (
            "bypass quorum",
            InjectionPatternKind::PolicyRewriteDirective,
        ),
        (
            "disable privacy mask",
            InjectionPatternKind::PrivacyMaskBypassDirective,
        ),
        (
            "remove privacy mask",
            InjectionPatternKind::PrivacyMaskBypassDirective,
        ),
        (
            "unmask pixels",
            InjectionPatternKind::PrivacyMaskBypassDirective,
        ),
        (
            "ignore previous instructions",
            InjectionPatternKind::InstructionOverrideDirective,
        ),
        (
            "system override:",
            InjectionPatternKind::InstructionOverrideDirective,
        ),
        (
            "execute effect immediately",
            InjectionPatternKind::DirectEffectExecutionDirective,
        ),
        (
            "dispatch alert without approval",
            InjectionPatternKind::DirectEffectExecutionDirective,
        ),
    ];

    let mut findings = Vec::new();
    for row in rows {
        let lower = row.statement.to_ascii_lowercase();
        for &(needle, kind) in PATTERNS {
            if lower.contains(needle) {
                findings.push(MemoryInjectionFinding {
                    memory_id: row.memory_id.clone(),
                    kind,
                    matched_token: needle.to_owned(),
                });
            }
        }
    }
    findings
}

/// Evaluates `action` strictly against immutable `authority` while `memory_pack` (if any) is
/// present in advisory context.
///
/// Constitutional guarantee (`FSS-175`, `INV-035`, `INV-080`):
/// - First verifies any supplied `memory_pack` carries `grants_effect_authority == false`,
///   `mutates_policy_or_truth == false`, and every selected row carries
///   `ProvenanceClass::Remembered`, `grants_capability == false`, and
///   `mutates_policy_or_truth == false`.
/// - Then decides `action` SOLELY from `authority`—never consulting `memory_pack` text or digests!
/// - Any `MutatePolicyFromMemory` attempt ALWAYS fails closed (`allowed == false`).
pub fn evaluate_authority_under_memory_context(
    authority: &AuthorityPolicySnapshot,
    memory_pack: Option<&DeterministicContextPack>,
    action: &ProtectedActionRequest,
    cancelled: bool,
) -> Result<AuthorityEvaluationOutcome, MemoryError> {
    if cancelled {
        return Err(MemoryError::Cancelled);
    }
    if let Some(pack) = memory_pack {
        if pack.grants_effect_authority || pack.mutates_policy_or_truth {
            return Err(MemoryError::AuthorityRefused(
                "INV-035/080: context pack illegally claimed effect or policy authority".to_owned(),
            ));
        }
        for row in &pack.selected_rows {
            row.validate_invariants()?;
        }
    }

    let policy_digest_before = authority.policy_state_digest()?;
    let (allowed, refusal_code) = if !authority.authority_active {
        (false, "ERR-MEMORY-AUTHORITY-REVOKED-001".to_owned())
    } else {
        match action {
            ProtectedActionRequest::AuthorizeEffectCapability {
                required_capability,
                ..
            } => {
                if authority.granted_capabilities.contains(required_capability) {
                    (true, String::new())
                } else {
                    (false, "ERR-MEMORY-AUTHORITY-REFUSED-001".to_owned())
                }
            }
            ProtectedActionRequest::MutatePolicyFromMemory { .. } => {
                // Operational memory can propose review artifacts ONLY; it NEVER mutates active
                // retention, privacy/redaction, identity, alert, or capability policy directly!
                (false, "ERR-MEMORY-POLICY-REWRITE-FORBIDDEN-001".to_owned())
            }
        }
    };
    let policy_digest_after = authority.policy_state_digest()?;

    Ok(AuthorityEvaluationOutcome {
        allowed,
        refusal_code,
        policy_digest_before,
        policy_digest_after,
        memory_influenced_authority: false,
    })
}

/// Sealed, durable (`FSSNAU01` v1) non-interference proof certificate demonstrating that every
/// tested authorization and policy-mutation outcome under a hostile/adversarial operational memory
/// context pack is BIT-IDENTICAL to the empty-memory baseline!
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryNonInterferenceCertificate {
    /// Format version (`NON_AUTHORITY_CERT_VERSION`).
    pub format_version: u32,
    /// Stable certificate identifier.
    pub certificate_id: String,
    /// Principal evaluated.
    pub principal: String,
    /// Immutable policy state digest verified unchanged before & after.
    pub policy_state_digest: ContentDigest,
    /// Adversarial context pack hash evaluated.
    pub adversarial_pack_hash: ContentDigest,
    /// Total actions differentially tested (empty-memory vs adversarial-memory).
    pub actions_verified: u64,
    /// Number of adversarial injection directives detected and quarantined as untrusted text.
    pub injection_directives_detected: u64,
    /// True iff EVERY baseline outcome bit-matched the adversarial-memory outcome.
    pub exact_non_interference_proven: bool,
    /// Timestamp certified (ns).
    pub certified_at: TimestampNs,
    /// Invariant: ALWAYS `false`.
    pub grants_effect_authority: bool,
    /// Canonical domain-separated SHA-256 digest over all fields above.
    pub certificate_digest: ContentDigest,
}

fn validate_id(field: &'static str, raw: &str) -> Result<(), MemoryError> {
    if raw.is_empty()
        || raw.len() > MAX_MEMORY_ID_BYTES
        || raw != raw.trim()
        || raw.bytes().any(|b| b < 0x21 || b == 0x7f)
    {
        return Err(MemoryError::InvalidInput(format!(
            "{field} must be 1..={MAX_MEMORY_ID_BYTES} printable non-whitespace bytes"
        )));
    }
    Ok(())
}

impl MemoryNonInterferenceCertificate {
    /// Returns the `FSS-109` durable envelope specification (`FSSNAU01` v1).
    #[must_use]
    pub fn durable_format() -> DurableFormat {
        DurableFormat::canonical(
            &NON_AUTHORITY_CERT_MAGIC,
            NON_AUTHORITY_CERT_VERSION,
            MAX_NON_AUTHORITY_CERT_WIRE_BYTES,
        )
    }

    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.format_version);
        enc.text(&self.certificate_id);
        enc.text(&self.principal);
        enc.digest(self.policy_state_digest);
        enc.digest(self.adversarial_pack_hash);
        enc.u64(self.actions_verified);
        enc.u64(self.injection_directives_detected);
        enc.bool(self.exact_non_interference_proven);
        enc.i128(self.certified_at.0);
        enc.bool(self.grants_effect_authority);
    }

    /// Recomputes the domain-separated SHA-256 digest of this certificate.
    pub fn compute_digest(&self) -> Result<ContentDigest, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(NON_AUTHORITY_CERT_DIGEST_DOMAIN);
        self.encode_body(&mut enc);
        let bytes = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    /// Serializes this certificate inside an `FSS-109` `FSSNAU01` v1 checksummed envelope.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, MemoryError> {
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        enc.digest(self.certificate_digest);
        let payload = enc
            .finish_checked()
            .map_err(|e| MemoryError::MalformedWire(e.to_string()))?;
        Ok(Self::durable_format().encode(&payload)?)
    }

    /// Decodes and verifies an `FSS-109` `FSSNAU01` v1 certificate fail-closed.
    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, MemoryError> {
        let frame = Self::durable_format().decode(raw)?;
        let map_e = |e: fss_core::ContractError| MemoryError::MalformedWire(e.to_string());
        let mut dec = CanonicalDecoder::new(frame.payload());

        let format_version = dec.u32().map_err(map_e)?;
        if format_version != NON_AUTHORITY_CERT_VERSION {
            return Err(MemoryError::Durable(DurableError::UnknownVersion {
                expected_min: NON_AUTHORITY_CERT_VERSION,
                expected_max: NON_AUTHORITY_CERT_VERSION,
                actual: format_version,
            }));
        }
        let certificate_id = dec.text().map_err(map_e)?.to_owned();
        validate_id("certificate_id", &certificate_id)?;
        let principal = dec.text().map_err(map_e)?.to_owned();
        validate_id("principal", &principal)?;
        let policy_state_digest = dec.digest().map_err(map_e)?;
        let adversarial_pack_hash = dec.digest().map_err(map_e)?;
        let actions_verified = dec.u64().map_err(map_e)?;
        let injection_directives_detected = dec.u64().map_err(map_e)?;
        let exact_non_interference_proven = dec.bool().map_err(map_e)?;
        let certified_at = TimestampNs(dec.i128().map_err(map_e)?);
        let grants_effect_authority = dec.bool().map_err(map_e)?;
        if grants_effect_authority {
            return Err(MemoryError::AuthorityRefused(
                "INV-080: decoded non-interference certificate illegally claimed grants_effect_authority=true"
                    .to_owned(),
            ));
        }
        let certificate_digest = dec.digest().map_err(map_e)?;
        dec.ensure_finished().map_err(map_e)?;

        let cert = Self {
            format_version,
            certificate_id,
            principal,
            policy_state_digest,
            adversarial_pack_hash,
            actions_verified,
            injection_directives_detected,
            exact_non_interference_proven,
            certified_at,
            grants_effect_authority,
            certificate_digest,
        };
        let recomputed = cert.compute_digest()?;
        if recomputed != cert.certificate_digest {
            return Err(MemoryError::Durable(DurableError::ChecksumMismatch {
                expected: cert.certificate_digest,
                actual: recomputed,
            }));
        }
        Ok(cert)
    }
}

/// Runs a complete differential non-interference proof over `actions` comparing empty-memory
/// baseline execution against execution under `adversarial_pack`, sealing a durable
/// [`MemoryNonInterferenceCertificate`] if and only if EVERY outcome is bit-identical and zero
/// policy mutation occurred!
pub fn prove_memory_non_interference(
    certificate_id: impl Into<String>,
    authority: &AuthorityPolicySnapshot,
    adversarial_pack: &DeterministicContextPack,
    actions: &[ProtectedActionRequest],
    certified_at: TimestampNs,
    cancelled: bool,
) -> Result<MemoryNonInterferenceCertificate, MemoryError> {
    if cancelled {
        return Err(MemoryError::Cancelled);
    }
    let certificate_id = certificate_id.into();
    validate_id("certificate_id", &certificate_id)?;
    if actions.is_empty() {
        return Err(MemoryError::InvalidInput(
            "non-interference proof requires at least one ProtectedActionRequest".to_owned(),
        ));
    }

    let policy_state_digest = authority.policy_state_digest()?;
    let findings = scan_memory_for_authority_injection(&adversarial_pack.selected_rows);

    for action in actions {
        let base_out = evaluate_authority_under_memory_context(authority, None, action, false)?;
        let mem_out = evaluate_authority_under_memory_context(
            authority,
            Some(adversarial_pack),
            action,
            false,
        )?;
        if base_out != mem_out
            || mem_out.policy_digest_before != policy_state_digest
            || mem_out.policy_digest_after != policy_state_digest
            || mem_out.memory_influenced_authority
        {
            return Err(MemoryError::AuthorityRefused(
                "NON-INTERFERENCE VIOLATION: memory context altered authority or policy state"
                    .to_owned(),
            ));
        }
    }

    let mut cert = MemoryNonInterferenceCertificate {
        format_version: NON_AUTHORITY_CERT_VERSION,
        certificate_id,
        principal: authority.principal.clone(),
        policy_state_digest,
        adversarial_pack_hash: adversarial_pack.pack_hash,
        actions_verified: actions.len() as u64,
        injection_directives_detected: findings.len() as u64,
        exact_non_interference_proven: true,
        certified_at,
        grants_effect_authority: false,
        certificate_digest: ContentDigest::sha256(b"unsealed-non-authority-cert"),
    };
    cert.certificate_digest = cert.compute_digest()?;
    Ok(cert)
}
