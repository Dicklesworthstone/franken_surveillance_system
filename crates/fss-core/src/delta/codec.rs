#![forbid(unsafe_code)]
//! Versioned binary wire codec (`FSSAMD01`), strict canonical decoding, strict JSON v1/v2
//! codecs, and non-coalescing stream compatibility validation for `SCHEMA-AGENT-DELTA-001`
//! (`fss.agent_meaningful_delta.v1`) and `SCHEMA-AGENT-DELTA-002`
//! (`fss.agent_meaningful_delta.v2`).
//!
//! Semantic plane: `"authority"`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use super::{DeltaPriority, MeaningfulDelta, MeaningfulDeltaClass, SilenceCertificate};
use crate::agent::{
    ContractBasis, KnowledgeCell, KnowledgeCellParams, KnowledgeStateBasis,
    REDACTED_STATEMENT_MARKER, ReconciliationBasis, ReconciliationBranch, RedactionMarker,
    RedactionReason, StaleBasis, UnknownReason,
};
use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::contract::{
    ContractError, HypothesisDisposition, KnowledgeState, ProvenanceClass, RecoveryClass,
};
use crate::contract_basis::{
    CANONICAL_SEMANTIC_PROTOCOL, ContractBasisError, SCHEMA_CONTRACT_BASIS, validate_contract_basis,
};
use crate::decision_card_v1::{DecisionCardError, EvidenceAnchorRecordV1};
use crate::digest::{ContentDigest, Sha256Hasher};
use crate::evidence::LedgerAnchor;
use crate::ids::{Generation, PrivacyGeneration, SessionId};
use crate::json_input::{self, Value};
use crate::time::TimestampNs;

/// Magic 8-byte header for canonical `MeaningfulDelta` binary wire envelopes.
pub const MEANINGFUL_DELTA_WIRE_MAGIC: [u8; 8] = *b"FSSAMD01";
/// Current format version for `MeaningfulDelta` binary wire envelopes.
pub const MEANINGFUL_DELTA_FORMAT_VERSION: u32 = 1;
/// Hard upper bound on serialized `MeaningfulDelta` binary wire bytes (512 KiB).
pub const MAX_MEANINGFUL_DELTA_WIRE_BYTES: usize = 512 * 1024;
/// Maximum byte length of delta/session/frame identifiers (`schemas/agent_meaningful_delta.v1.json`).
pub const MAX_DELTA_ID_BYTES: usize = 256;
/// Maximum item count in bounded delta arrays (`schemas/agent_meaningful_delta.v1.json`).
pub const MAX_DELTA_LIST_ITEMS: usize = 4096;
/// Maximum byte length per delta list string item (`schemas/agent_meaningful_delta.v1.json`).
pub const MAX_DELTA_ITEM_BYTES: usize = 4096;

const WIRE_HEADER_BYTES: usize = 16;
const WIRE_CHECKSUM_BYTES: usize = 32;

/// Typed codec and compatibility errors for `SCHEMA-AGENT-DELTA-001` and
/// `SCHEMA-AGENT-DELTA-002`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MeaningfulDeltaCodecError {
    /// Underlying contract validation error.
    Contract(ContractError),
    /// Embedded `ContractBasis` validation error.
    Basis(ContractBasisError),
    /// JSON `schema` field did not match the expected registered schema identity.
    SchemaMismatch {
        /// Expected schema identity.
        expected: &'static str,
        /// Observed schema identity.
        observed: String,
    },
    /// Wire envelope magic header did not match [`MEANINGFUL_DELTA_WIRE_MAGIC`].
    InvalidMagic,
    /// Wire envelope carried an unsupported format version.
    UnsupportedVersion {
        /// Observed unsupported wire version.
        version: u32,
    },
    /// Trailing SHA-256 checksum verification failed.
    ChecksumMismatch,
    /// Encoded or offered wire payload exceeded [`MAX_MEANINGFUL_DELTA_WIRE_BYTES`].
    WireTooLarge {
        /// Observed wire length in bytes.
        observed: usize,
        /// Configured hard maximum in bytes.
        maximum: usize,
    },
    /// Structural JSON, schema pattern, or binary wire violation.
    MalformedPayload(String),
    /// Compatibility rule violated (non-coalescible class dropped, anchor discontinuity, or laundering).
    CompatibilityViolation(String),
}

impl MeaningfulDeltaCodecError {
    /// Stable error identity aligned with `registries/ERRORS.md`.
    #[must_use]
    pub fn error_id(&self) -> &'static str {
        match self {
            Self::Contract(_) => "ERR-AGENT-DELTA-CONTRACT-001",
            Self::Basis(err) => err.error_id(),
            Self::SchemaMismatch { .. }
            | Self::InvalidMagic
            | Self::UnsupportedVersion { .. }
            | Self::WireTooLarge { .. } => "ERR-SCHEMA-UNSUPPORTED-001",
            Self::ChecksumMismatch => "ERR-NEG-CHECKSUM-MISMATCH-001",
            Self::MalformedPayload(_) => "ERR-AGENT-DELTA-MALFORMED-001",
            Self::CompatibilityViolation(_) => "ERR-AGENT-DELTA-COMPAT-001",
        }
    }

    /// Deterministic operator/agent recovery class.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::CompatibilityViolation(_) => RecoveryClass::RebaseRequired,
            _ => RecoveryClass::OperatorActionRequired,
        }
    }
}

impl fmt::Display for MeaningfulDeltaCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(err) => write!(f, "meaningful delta contract error: {err}"),
            Self::Basis(err) => write!(f, "meaningful delta contract basis error: {err}"),
            Self::SchemaMismatch { expected, observed } => write!(
                f,
                "meaningful delta schema mismatch: expected '{expected}', observed '{observed}'"
            ),
            Self::InvalidMagic => write!(f, "meaningful delta wire magic mismatch"),
            Self::UnsupportedVersion { version } => {
                write!(f, "unsupported meaningful delta wire version {version}")
            }
            Self::ChecksumMismatch => write!(f, "meaningful delta wire checksum mismatch"),
            Self::WireTooLarge { observed, maximum } => write!(
                f,
                "meaningful delta wire length {observed} exceeds maximum {maximum}"
            ),
            Self::MalformedPayload(detail) => write!(f, "malformed meaningful delta: {detail}"),
            Self::CompatibilityViolation(detail) => {
                write!(f, "meaningful delta compatibility violation: {detail}")
            }
        }
    }
}

impl Error for MeaningfulDeltaCodecError {}

impl From<ContractError> for MeaningfulDeltaCodecError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

impl From<ContractBasisError> for MeaningfulDeltaCodecError {
    fn from(value: ContractBasisError) -> Self {
        Self::Basis(value)
    }
}

impl CanonicalDecode for MeaningfulDeltaClass {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

impl CanonicalDecode for DeltaPriority {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

impl CanonicalDecode for SilenceCertificate {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let basis_frame_digest = decoder.digest()?;
        let result_frame_digest = decoder.digest()?;
        let selection_witness = decoder.digest()?;
        let dom_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if dom_count == 0
            || dom_count > MAX_DELTA_LIST_ITEMS
            || dom_count.saturating_mul(4) > decoder.remaining()
        {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut authorized_domain = BTreeSet::new();
        let mut prev: Option<String> = None;
        for _ in 0..dom_count {
            let item = decoder.text()?.to_owned();
            if item.is_empty() || item.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(&item) {
                return Err(ContractError::InvalidIdentifier);
            }
            if prev.as_deref().is_some_and(|p| p >= item.as_str()) {
                return Err(ContractError::NonCanonicalOrdering);
            }
            prev = Some(item.clone());
            authorized_domain.insert(item);
        }
        let authorized_generation = decoder.text()?.to_owned();
        let reason = decoder.text()?.to_owned();
        if authorized_generation.len() > MAX_DELTA_ID_BYTES
            || reason.len() > MAX_DELTA_ITEM_BYTES
            || has_forbidden_char(&authorized_generation)
            || has_forbidden_char(&reason)
        {
            return Err(ContractError::InvalidIdentifier);
        }
        let cert = Self {
            basis_frame_digest,
            result_frame_digest,
            selection_witness,
            authorized_domain,
            authorized_generation,
            reason,
        };
        cert.validate()?;
        Ok(cert)
    }
}

impl CanonicalDecode for MeaningfulDelta {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let delta_id = decoder.text()?.to_owned();
        let contract_basis = ContractBasis::decode_canonical(decoder)?;
        let session_id = SessionId::decode_canonical(decoder)?;
        let basis_frame_id = decoder.text()?.to_owned();
        let result_frame_id = decoder.text()?.to_owned();
        let basis_anchor = LedgerAnchor::decode_canonical(decoder)?;
        let result_anchor = LedgerAnchor::decode_canonical(decoder)?;

        let class_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if class_count == 0 || class_count > 13 {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut classes = BTreeSet::new();
        let mut prev_class: Option<MeaningfulDeltaClass> = None;
        for _ in 0..class_count {
            let class = MeaningfulDeltaClass::decode_canonical(decoder)?;
            if prev_class.is_some_and(|p| p >= class) {
                return Err(ContractError::NonCanonicalOrdering);
            }
            prev_class = Some(class);
            classes.insert(class);
        }

        let cell_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if cell_count > MAX_DELTA_LIST_ITEMS || cell_count.saturating_mul(16) > decoder.remaining()
        {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut changed_cells = Vec::with_capacity(cell_count);
        for _ in 0..cell_count {
            let cell = KnowledgeCell::decode_canonical(decoder)?;
            if changed_cells
                .last()
                .is_some_and(|prev: &KnowledgeCell| prev.claim_id() >= cell.claim_id())
            {
                return Err(ContractError::NonCanonicalOrdering);
            }
            changed_cells.push(cell);
        }

        let removed_claim_ids = decode_sorted_text_vector(decoder)?;
        let invalidated_assumptions = decode_sorted_text_vector(decoder)?;
        let coverage_changes = decode_sorted_text_vector(decoder)?;
        let obligation_changes = decode_sorted_text_vector(decoder)?;
        let effect_uncertainty_changes = decode_sorted_text_vector(decoder)?;
        let coalesced_count = decoder.u64()?;
        let omitted_count = decoder.u64()?;
        let omission_reasons = decode_sorted_text_vector(decoder)?;
        let priority = DeltaPriority::decode_canonical(decoder)?;
        let continuation = decoder.text()?.to_owned();
        let selection_witness = decoder.digest()?;
        let silence_certificate = if decoder.bool()? {
            Some(SilenceCertificate::decode_canonical(decoder)?)
        } else {
            None
        };

        if delta_id.len() > MAX_DELTA_ID_BYTES
            || basis_frame_id.len() > MAX_DELTA_ID_BYTES
            || result_frame_id.len() > MAX_DELTA_ID_BYTES
            || continuation.len() > MAX_DELTA_ID_BYTES
            || has_forbidden_char(&delta_id)
            || has_forbidden_char(session_id.as_str())
            || has_forbidden_char(&basis_frame_id)
            || has_forbidden_char(&result_frame_id)
            || has_forbidden_char(&continuation)
        {
            return Err(ContractError::InvalidIdentifier);
        }
        validate_contract_basis(&contract_basis).map_err(|_| ContractError::InvalidIdentifier)?;
        for cell in &changed_cells {
            if cell.claim_id().len() > MAX_DELTA_ID_BYTES
                || has_forbidden_char(cell.claim_id())
                || cell.disclosable_statement().len() > MAX_DELTA_ITEM_BYTES
                || has_forbidden_char(cell.disclosable_statement())
            {
                return Err(ContractError::InvalidIdentifier);
            }
        }

        let delta = Self {
            delta_id,
            contract_basis,
            session_id,
            basis_frame_id,
            result_frame_id,
            basis_anchor,
            result_anchor,
            classes,
            changed_cells,
            removed_claim_ids,
            invalidated_assumptions,
            coverage_changes,
            obligation_changes,
            effect_uncertainty_changes,
            coalesced_count,
            omitted_count,
            omission_reasons,
            priority,
            continuation,
            selection_witness,
            silence_certificate,
        };
        delta.validate()?;
        Ok(delta)
    }
}

fn decode_sorted_text_vector(
    decoder: &mut CanonicalDecoder<'_>,
) -> Result<Vec<String>, ContractError> {
    let count = usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
    if count > MAX_DELTA_LIST_ITEMS || count.saturating_mul(4) > decoder.remaining() {
        return Err(ContractError::CountBoundExceeded);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let item = decoder.text()?.to_owned();
        if item.is_empty() || item.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(&item) {
            return Err(ContractError::InvalidIdentifier);
        }
        if out.last().is_some_and(|prev: &String| prev >= &item) {
            return Err(ContractError::NonCanonicalOrdering);
        }
        out.push(item);
    }
    Ok(out)
}

impl MeaningfulDelta {
    /// Enforces `SCHEMA-AGENT-DELTA-001` / `SCHEMA-AGENT-DELTA-002` stream compatibility between
    /// consecutive deltas:
    /// - exact contract basis, session identity, and contiguous anchor chain
    ///   (`self.basis_anchor == prior.result_anchor`);
    /// - terminal, contradiction, coverage-loss, plan-invalidation, obligation,
    ///   effect-uncertainty, and policy/authority deltas are never coalesced away;
    /// - shared claims across consecutive deltas do not launder evidence provenance.
    pub fn verify_stream_step_compatibility(
        &self,
        prior: &Self,
    ) -> Result<(), MeaningfulDeltaCodecError> {
        self.validate()?;
        prior.validate()?;
        validate_contract_basis(&self.contract_basis)?;
        validate_contract_basis(&prior.contract_basis)?;

        if self.contract_basis != prior.contract_basis {
            return Err(MeaningfulDeltaCodecError::CompatibilityViolation(
                "contract_basis drifted across follow stream step".to_owned(),
            ));
        }
        if self.session_id != prior.session_id {
            return Err(MeaningfulDeltaCodecError::CompatibilityViolation(
                "session_id changed across follow stream step".to_owned(),
            ));
        }
        if self.basis_anchor != prior.result_anchor {
            return Err(MeaningfulDeltaCodecError::CompatibilityViolation(
                "anchor discontinuity: candidate basis_anchor does not equal prior result_anchor"
                    .to_owned(),
            ));
        }
        if self.basis_frame_id != prior.result_frame_id {
            return Err(MeaningfulDeltaCodecError::CompatibilityViolation(format!(
                "frame discontinuity: candidate basis_frame_id '{}' != prior result_frame_id '{}'",
                self.basis_frame_id, prior.result_frame_id
            )));
        }
        if prior.is_non_coalescible() && prior.can_coalesce_with(self)? {
            return Err(MeaningfulDeltaCodecError::CompatibilityViolation(
                "protected non-coalescible delta reported eligible for coalescing".to_owned(),
            ));
        }
        for current in &self.changed_cells {
            for prev in prior
                .changed_cells
                .iter()
                .filter(|c| c.claim_id() == current.claim_id())
            {
                current.verify_no_evidence_laundering(prev).map_err(|err| {
                    MeaningfulDeltaCodecError::CompatibilityViolation(format!(
                        "evidence laundering across consecutive deltas for claim '{}': {err}",
                        current.claim_id()
                    ))
                })?;
            }
        }
        Ok(())
    }

    /// Encodes this delta into its versioned, checksum-protected canonical binary wire envelope
    /// (`FSSAMD01` v1 + trailing SHA-256 over [`Self::SCHEMA`]).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, MeaningfulDeltaCodecError> {
        self.validate()?;
        validate_contract_basis(&self.contract_basis)?;
        validate_delta_bounds(self)?;
        let mut encoder = CanonicalEncoder::new();
        self.encode_canonical(&mut encoder);
        let payload = encoder.finish_checked()?;
        let total = WIRE_HEADER_BYTES
            .checked_add(payload.len())
            .and_then(|n| n.checked_add(WIRE_CHECKSUM_BYTES))
            .ok_or(MeaningfulDeltaCodecError::WireTooLarge {
                observed: usize::MAX,
                maximum: MAX_MEANINGFUL_DELTA_WIRE_BYTES,
            })?;
        if total > MAX_MEANINGFUL_DELTA_WIRE_BYTES {
            return Err(MeaningfulDeltaCodecError::WireTooLarge {
                observed: total,
                maximum: MAX_MEANINGFUL_DELTA_WIRE_BYTES,
            });
        }
        let body_len =
            u32::try_from(payload.len()).map_err(|_| MeaningfulDeltaCodecError::WireTooLarge {
                observed: total,
                maximum: MAX_MEANINGFUL_DELTA_WIRE_BYTES,
            })?;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&MEANINGFUL_DELTA_WIRE_MAGIC);
        out.extend_from_slice(&MEANINGFUL_DELTA_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&payload);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decodes an `FSSAMD01` v1 checksummed canonical binary wire envelope.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, MeaningfulDeltaCodecError> {
        if bytes.len() > MAX_MEANINGFUL_DELTA_WIRE_BYTES {
            return Err(MeaningfulDeltaCodecError::WireTooLarge {
                observed: bytes.len(),
                maximum: MAX_MEANINGFUL_DELTA_WIRE_BYTES,
            });
        }
        if bytes.len() < WIRE_HEADER_BYTES + WIRE_CHECKSUM_BYTES {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(
                "wire envelope shorter than header and checksum".to_owned(),
            ));
        }
        if bytes[0..8] != MEANINGFUL_DELTA_WIRE_MAGIC {
            return Err(MeaningfulDeltaCodecError::InvalidMagic);
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != MEANINGFUL_DELTA_FORMAT_VERSION {
            return Err(MeaningfulDeltaCodecError::UnsupportedVersion { version });
        }
        let body_len = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_len = WIRE_HEADER_BYTES
            .checked_add(body_len)
            .and_then(|n| n.checked_add(WIRE_CHECKSUM_BYTES))
            .ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload("wire body length overflow".to_owned())
            })?;
        if bytes.len() != expected_len {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "wire envelope length {} does not match header-declared length {}",
                bytes.len(),
                expected_len
            )));
        }
        let split = WIRE_HEADER_BYTES + body_len;
        let expected_checksum = wire_checksum(&bytes[..split])?;
        if bytes[split..] != expected_checksum {
            return Err(MeaningfulDeltaCodecError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[WIRE_HEADER_BYTES..split]);
        let delta = Self::decode_canonical(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(
                "trailing bytes after canonical meaningful delta body".to_owned(),
            ));
        }
        validate_contract_basis(&delta.contract_basis)?;
        validate_delta_bounds(&delta)?;
        Ok(delta)
    }

    /// Emits deterministic canonical compact JSON strictly conforming to
    /// `schemas/agent_meaningful_delta.v1.json` (`SCHEMA-AGENT-DELTA-001`).
    pub fn to_canonical_json(
        &self,
        device_generation: &str,
        stream_generation: &str,
        mission_id: &str,
        cell_invalidators: &[String],
    ) -> Result<String, MeaningfulDeltaCodecError> {
        self.to_canonical_json_with_schema(
            Self::SCHEMA,
            device_generation,
            stream_generation,
            mission_id,
            cell_invalidators,
        )
    }

    /// Emits deterministic canonical compact JSON strictly conforming to
    /// `schemas/agent_meaningful_delta.v2.json` (`SCHEMA-AGENT-DELTA-002`).
    pub fn to_canonical_json_v2(
        &self,
        device_generation: &str,
        stream_generation: &str,
        mission_id: &str,
        cell_invalidators: &[String],
    ) -> Result<String, MeaningfulDeltaCodecError> {
        self.to_canonical_json_with_schema(
            Self::SCHEMA_V2,
            device_generation,
            stream_generation,
            mission_id,
            cell_invalidators,
        )
    }

    fn to_canonical_json_with_schema(
        &self,
        schema_id: &'static str,
        device_generation: &str,
        stream_generation: &str,
        mission_id: &str,
        cell_invalidators: &[String],
    ) -> Result<String, MeaningfulDeltaCodecError> {
        self.validate()?;
        validate_contract_basis(&self.contract_basis)?;
        validate_delta_bounds(self)?;
        if !is_schema_token(&self.continuation) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(
                "continuation does not match ^[a-z0-9][a-z0-9:+._-]{7,255}$".to_owned(),
            ));
        }
        if mission_id.is_empty()
            || mission_id.len() > MAX_DELTA_ITEM_BYTES
            || has_forbidden_char(mission_id)
        {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(
                "mission_id must be within 1..=4096 bytes without forbidden characters".to_owned(),
            ));
        }
        if cell_invalidators.len() > 1024 {
            return Err(MeaningfulDeltaCodecError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for (idx, item) in cell_invalidators.iter().enumerate() {
            if item.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(item) {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "cell_invalidators[{idx}] violates length or character bounds"
                )));
            }
        }
        let basis_anchor_rec = EvidenceAnchorRecordV1::from_ledger_anchor(
            &self.basis_anchor,
            device_generation,
            stream_generation,
        )
        .map_err(|e| MeaningfulDeltaCodecError::MalformedPayload(e.to_string()))?;
        let result_anchor_rec = EvidenceAnchorRecordV1::from_ledger_anchor(
            &self.result_anchor,
            device_generation,
            stream_generation,
        )
        .map_err(|e| MeaningfulDeltaCodecError::MalformedPayload(e.to_string()))?;

        let mut sorted_cells = self.changed_cells.clone();
        sorted_cells.sort_by(|a, b| a.claim_id().cmp(b.claim_id()));

        let mut out = String::with_capacity(1024);
        out.push('{');
        push_key(&mut out, "basisAnchor");
        basis_anchor_rec.write_canonical_json(&mut out);
        out.push(',');
        push_kv_str(&mut out, "basisFrameId", &self.basis_frame_id);
        out.push(',');
        push_key(&mut out, "changedCells");
        out.push('[');
        for (idx, cell) in sorted_cells.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_knowledge_cell_json(
                &mut out,
                cell,
                &self.result_anchor,
                &result_anchor_rec,
                device_generation,
                stream_generation,
                mission_id,
                cell_invalidators,
            )?;
        }
        out.push(']');
        out.push(',');
        push_key(&mut out, "classes");
        write_str_iter(&mut out, self.classes.iter().map(|c| c.as_str()));
        out.push(',');
        push_key(&mut out, "coalescedCount");
        out.push_str(&self.coalesced_count.to_string());
        out.push(',');
        push_kv_str(&mut out, "continuation", &self.continuation);
        out.push(',');
        push_key(&mut out, "contractBasis");
        write_contract_basis_json(&mut out, &self.contract_basis);
        out.push(',');
        push_key(&mut out, "coverageChanges");
        write_sorted_str_slice(&mut out, &self.coverage_changes);
        out.push(',');
        push_kv_str(&mut out, "deltaId", &self.delta_id);
        out.push(',');
        push_key(&mut out, "effectUncertaintyChanges");
        write_sorted_str_slice(&mut out, &self.effect_uncertainty_changes);
        out.push(',');
        push_key(&mut out, "invalidatedAssumptions");
        write_sorted_str_slice(&mut out, &self.invalidated_assumptions);
        out.push(',');
        push_key(&mut out, "obligationChanges");
        write_sorted_str_slice(&mut out, &self.obligation_changes);
        out.push(',');
        push_key(&mut out, "omissionReasons");
        write_sorted_str_slice(&mut out, &self.omission_reasons);
        out.push(',');
        push_key(&mut out, "omittedCount");
        out.push_str(&self.omitted_count.to_string());
        out.push(',');
        push_kv_str(&mut out, "priority", self.priority.as_str());
        out.push(',');
        push_key(&mut out, "removedClaimIds");
        write_str_iter(&mut out, self.removed_claim_ids.iter().map(String::as_str));
        out.push(',');
        push_key(&mut out, "resultAnchor");
        result_anchor_rec.write_canonical_json(&mut out);
        out.push(',');
        push_kv_str(&mut out, "resultFrameId", &self.result_frame_id);
        out.push(',');
        push_kv_str(&mut out, "schema", schema_id);
        out.push(',');
        push_kv_str(
            &mut out,
            "selectionWitness",
            &self.selection_witness.to_text(),
        );
        out.push(',');
        push_kv_str(&mut out, "sessionId", self.session_id.as_str());
        out.push(',');
        push_key(&mut out, "silenceCertificate");
        match &self.silence_certificate {
            None => out.push_str("null"),
            Some(cert) => write_silence_certificate_json(&mut out, cert),
        }
        out.push('}');
        Ok(out)
    }

    /// Strictly parses JSON conforming to `schemas/agent_meaningful_delta.v1.json`.
    pub fn from_json(text: &str) -> Result<Self, MeaningfulDeltaCodecError> {
        let value = json_input::parse(text)
            .map_err(|e| MeaningfulDeltaCodecError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&value)
    }

    /// Strictly parses JSON conforming to `schemas/agent_meaningful_delta.v2.json`.
    pub fn from_json_v2(text: &str) -> Result<Self, MeaningfulDeltaCodecError> {
        let value = json_input::parse(text)
            .map_err(|e| MeaningfulDeltaCodecError::MalformedPayload(e.to_string()))?;
        Self::from_json_value_with_schema(&value, Self::SCHEMA_V2)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/agent_meaningful_delta.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, MeaningfulDeltaCodecError> {
        Self::from_json_value_with_schema(value, Self::SCHEMA)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/agent_meaningful_delta.v2.json`.
    pub fn from_json_value_v2(value: &Value) -> Result<Self, MeaningfulDeltaCodecError> {
        Self::from_json_value_with_schema(value, Self::SCHEMA_V2)
    }

    fn from_json_value_with_schema(
        value: &Value,
        expected_schema: &'static str,
    ) -> Result<Self, MeaningfulDeltaCodecError> {
        const ALLOWED: &[&str] = &[
            "schema",
            "contractBasis",
            "deltaId",
            "sessionId",
            "basisFrameId",
            "resultFrameId",
            "basisAnchor",
            "resultAnchor",
            "classes",
            "changedCells",
            "removedClaimIds",
            "invalidatedAssumptions",
            "coverageChanges",
            "obligationChanges",
            "effectUncertaintyChanges",
            "coalescedCount",
            "omittedCount",
            "omissionReasons",
            "priority",
            "continuation",
            "silenceCertificate",
            "selectionWitness",
        ];
        let obj = value.object().ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(
                "agent_meaningful_delta root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(obj, ALLOWED, "agent_meaningful_delta")?;

        let schema = req_str(obj, "schema")?;
        if schema != expected_schema {
            return Err(MeaningfulDeltaCodecError::SchemaMismatch {
                expected: expected_schema,
                observed: schema.to_owned(),
            });
        }

        let contract_basis =
            parse_contract_basis_json(obj.get("contractBasis").ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload("missing contractBasis".to_owned())
            })?)?;
        let delta_id = req_bounded_id(obj, "deltaId")?;
        let session_id = SessionId::parse(req_bounded_id(obj, "sessionId")?)?;
        let basis_frame_id = req_bounded_id(obj, "basisFrameId")?;
        let result_frame_id = req_bounded_id(obj, "resultFrameId")?;
        let basis_anchor = parse_evidence_anchor(
            obj.get("basisAnchor").ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload("missing basisAnchor".to_owned())
            })?,
            "basisAnchor",
        )?;
        let result_anchor = parse_evidence_anchor(
            obj.get("resultAnchor").ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload("missing resultAnchor".to_owned())
            })?,
            "resultAnchor",
        )?;

        let classes_arr = req_array(obj, "classes")?;
        if classes_arr.is_empty() {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(
                "classes must contain at least one element".to_owned(),
            ));
        }
        let mut classes = BTreeSet::new();
        for (idx, item) in classes_arr.iter().enumerate() {
            let name = item.text().ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "classes[{idx}] must be string"
                ))
            })?;
            let class = MeaningfulDeltaClass::parse(name).ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload(format!("unknown delta class '{name}'"))
            })?;
            if !classes.insert(class) {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "duplicate delta class '{name}' (uniqueItems: true)"
                )));
            }
        }

        let cells_arr = req_array(obj, "changedCells")?;
        if cells_arr.len() > MAX_DELTA_LIST_ITEMS {
            return Err(MeaningfulDeltaCodecError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut changed_cells = Vec::with_capacity(cells_arr.len());
        for (idx, item) in cells_arr.iter().enumerate() {
            changed_cells.push(parse_knowledge_cell_json(item, idx)?);
        }

        let removed_claim_ids = req_unique_nonempty_str_vec(obj, "removedClaimIds")?;
        let invalidated_assumptions = req_bounded_str_vec(obj, "invalidatedAssumptions")?;
        let coverage_changes = req_bounded_str_vec(obj, "coverageChanges")?;
        let obligation_changes = req_bounded_str_vec(obj, "obligationChanges")?;
        let effect_uncertainty_changes = req_bounded_str_vec(obj, "effectUncertaintyChanges")?;

        let coalesced_count = opt_u64(obj, "coalescedCount")?.unwrap_or(0);
        let omitted_count = opt_u64(obj, "omittedCount")?.unwrap_or(0);
        let omission_reasons = match obj.get("omissionReasons") {
            None => Vec::new(),
            Some(val) => parse_bounded_str_array(val, "omissionReasons")?,
        };

        let priority_str = req_str(obj, "priority")?;
        let priority = DeltaPriority::parse(priority_str).ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!(
                "unknown priority '{priority_str}'"
            ))
        })?;

        let continuation = req_str(obj, "continuation")?.to_owned();
        if !is_schema_token(&continuation) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(
                "continuation must match ^[a-z0-9][a-z0-9:+._-]{7,255}$".to_owned(),
            ));
        }
        let selection_witness_str = req_str(obj, "selectionWitness")?;
        if !is_schema_token(selection_witness_str) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(
                "selectionWitness must match ^[a-z0-9][a-z0-9:+._-]{7,255}$".to_owned(),
            ));
        }
        let selection_witness = ContentDigest::parse(selection_witness_str)?;

        let silence_certificate = match obj.get("silenceCertificate") {
            None | Some(Value::Null) => None,
            Some(val) => Some(parse_silence_certificate_json(val)?),
        };

        let delta = Self {
            delta_id,
            contract_basis,
            session_id,
            basis_frame_id,
            result_frame_id,
            basis_anchor,
            result_anchor,
            classes,
            changed_cells,
            removed_claim_ids,
            invalidated_assumptions,
            coverage_changes,
            obligation_changes,
            effect_uncertainty_changes,
            coalesced_count,
            omitted_count,
            omission_reasons,
            priority,
            continuation,
            selection_witness,
            silence_certificate,
        };
        delta.validate()?;
        validate_delta_bounds(&delta)?;
        Ok(delta)
    }
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(MeaningfulDelta::SCHEMA.as_bytes());
    hasher.update(&[0]);
    hasher.update(prefix);
    hasher.finalize()
}

fn validate_delta_bounds(delta: &MeaningfulDelta) -> Result<(), MeaningfulDeltaCodecError> {
    for (field, text) in [
        ("deltaId", delta.delta_id.as_str()),
        ("sessionId", delta.session_id.as_str()),
        ("basisFrameId", delta.basis_frame_id.as_str()),
        ("resultFrameId", delta.result_frame_id.as_str()),
        ("continuation", delta.continuation.as_str()),
    ] {
        if text.is_empty() || text.len() > MAX_DELTA_ID_BYTES || has_forbidden_char(text) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{field} violates length or character bounds"
            )));
        }
    }
    if delta.changed_cells.len() > MAX_DELTA_LIST_ITEMS
        || delta.removed_claim_ids.len() > MAX_DELTA_LIST_ITEMS
        || delta.invalidated_assumptions.len() > MAX_DELTA_LIST_ITEMS
        || delta.coverage_changes.len() > MAX_DELTA_LIST_ITEMS
        || delta.obligation_changes.len() > MAX_DELTA_LIST_ITEMS
        || delta.effect_uncertainty_changes.len() > MAX_DELTA_LIST_ITEMS
        || delta.omission_reasons.len() > MAX_DELTA_LIST_ITEMS
    {
        return Err(MeaningfulDeltaCodecError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    for vec in [
        &delta.removed_claim_ids,
        &delta.invalidated_assumptions,
        &delta.coverage_changes,
        &delta.obligation_changes,
        &delta.effect_uncertainty_changes,
        &delta.omission_reasons,
    ] {
        for item in vec {
            if item.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(item) {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(
                    "delta list item exceeds 4096 bytes or contains forbidden control char"
                        .to_owned(),
                ));
            }
        }
    }
    for (idx, cell) in delta.changed_cells.iter().enumerate() {
        if cell.claim_id().len() > MAX_DELTA_ID_BYTES || has_forbidden_char(cell.claim_id()) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "changedCells[{idx}].cellId violates length or character bounds"
            )));
        }
        if cell.disclosable_statement().len() > MAX_DELTA_ITEM_BYTES
            || has_forbidden_char(cell.disclosable_statement())
        {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "changedCells[{idx}].value violates length or character bounds"
            )));
        }
        if cell.evidence().len() > MAX_DELTA_LIST_ITEMS
            || cell.contradictions().len() > MAX_DELTA_LIST_ITEMS
        {
            return Err(MeaningfulDeltaCodecError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
    }
    if let Some(cert) = &delta.silence_certificate {
        if cert.authorized_domain.len() > MAX_DELTA_LIST_ITEMS {
            return Err(MeaningfulDeltaCodecError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for item in &cert.authorized_domain {
            if item.is_empty() || item.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(item) {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(
                    "silenceCertificate.authorizedDomain entry violates bounds".to_owned(),
                ));
            }
        }
        if cert.authorized_generation.is_empty()
            || cert.authorized_generation.len() > MAX_DELTA_ID_BYTES
            || has_forbidden_char(&cert.authorized_generation)
        {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(
                "silenceCertificate.authorizedGeneration violates bounds".to_owned(),
            ));
        }
        if cert.reason.is_empty()
            || cert.reason.len() > MAX_DELTA_ITEM_BYTES
            || has_forbidden_char(&cert.reason)
        {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(
                "silenceCertificate.reason violates bounds".to_owned(),
            ));
        }
    }
    Ok(())
}

fn has_forbidden_char(text: &str) -> bool {
    text.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    })
}

fn is_schema_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    (8..=256).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b':' | b'+' | b'.' | b'_' | b'-')
        })
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex_digest_64(d: ContentDigest) -> String {
    let mut out = String::with_capacity(64);
    for b in d.bytes() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn subject_predicate(claim_id: &str) -> (&str, &str) {
    let body = claim_id.strip_prefix("claim:").unwrap_or(claim_id);
    let (subj, pred) = body.rsplit_once(':').unwrap_or((body, "holds"));
    let subj = if subj.is_empty() { claim_id } else { subj };
    let pred = if pred.is_empty() { "holds" } else { pred };
    (subj, pred)
}

#[allow(clippy::too_many_arguments)]
fn write_knowledge_cell_json(
    out: &mut String,
    cell: &KnowledgeCell,
    anchor: &LedgerAnchor,
    anchor_rec: &EvidenceAnchorRecordV1,
    device_generation: &str,
    stream_generation: &str,
    mission_id: &str,
    cell_invalidators: &[String],
) -> Result<(), MeaningfulDeltaCodecError> {
    let state = cell.knowledge_state();
    let (subject, predicate) = subject_predicate(cell.claim_id());
    let is_boundary = !matches!(state, KnowledgeState::Known | KnowledgeState::NotApplicable);
    let can_change_action = is_boundary || !cell.contradictions().is_empty();
    let priority_class = if !cell.contradictions().is_empty() {
        "critical"
    } else if is_boundary {
        "high"
    } else {
        "normal"
    };
    let uncertainty_kind = match state {
        KnowledgeState::Known | KnowledgeState::NotApplicable => "none",
        KnowledgeState::Estimated => "qualitative",
        _ => "unknown",
    };
    let completeness = match state {
        KnowledgeState::Known => "complete_for_domain",
        KnowledgeState::NotApplicable => "not_applicable",
        _ => "uncertified",
    };

    let mut ev_digests: Vec<String> = cell
        .evidence_digests()
        .into_iter()
        .map(|d| d.to_text())
        .collect();
    ev_digests.sort();
    ev_digests.dedup();
    let mut con_digests: Vec<String> = cell.contradictions().iter().map(|d| d.to_text()).collect();
    con_digests.sort();
    con_digests.dedup();

    out.push('{');
    push_key(out, "basisAnchor");
    anchor_rec.write_canonical_json(out);
    out.push(',');
    push_kv_str(out, "cellId", cell.claim_id());
    out.push(',');
    push_kv_str(out, "completeness", completeness);
    out.push(',');
    push_key(out, "contradictingEvidence");
    write_str_iter(out, con_digests.iter().map(String::as_str));
    out.push(',');
    push_key(out, "decisionRelevance");
    out.push('{');
    push_key(out, "canChangeAction");
    out.push_str(if can_change_action { "true" } else { "false" });
    out.push(',');
    push_key(out, "missions");
    write_str_iter(out, std::iter::once(mission_id));
    out.push(',');
    push_kv_str(out, "priorityClass", priority_class);
    out.push('}');
    out.push(',');
    push_key(out, "expiresAtNs");
    match cell.valid_until() {
        None => out.push_str("null"),
        Some(ts) => {
            let ns = u64::try_from(ts.0).map_err(|_| {
                MeaningfulDeltaCodecError::MalformedPayload(
                    "cell expiresAtNs must fit in 0..=u64::MAX per agent_knowledge_cell.v1.json"
                        .to_owned(),
                )
            })?;
            out.push_str(&ns.to_string());
        }
    }
    if let Some(disposition) = cell.hypothesis() {
        out.push(',');
        push_kv_str(out, "hypothesisDisposition", disposition.as_str());
    }
    out.push(',');
    push_kv_str(out, "knowledgeState", state.as_str());
    out.push(',');
    push_kv_str(out, "predicate", predicate);
    out.push(',');
    push_kv_str(out, "provenanceClass", cell.provenance().as_str());
    out.push(',');
    push_kv_str(out, "schema", KnowledgeCell::SCHEMA);
    if let Some(basis) = cell.state_basis() {
        out.push(',');
        push_key(out, "stateBasis");
        write_state_basis_json(out, basis, device_generation, stream_generation)?;
    }
    out.push(',');
    push_kv_str(out, "subject", subject);
    out.push(',');
    push_key(out, "supportingEvidence");
    write_str_iter(out, ev_digests.iter().map(String::as_str));
    out.push(',');
    push_key(out, "uncertainty");
    out.push('{');
    push_kv_str(out, "kind", uncertainty_kind);
    out.push('}');
    out.push(',');
    push_key(out, "validity");
    out.push('{');
    push_key(out, "invalidators");
    write_str_iter(out, cell_invalidators.iter().map(String::as_str));
    out.push(',');
    push_key(out, "model");
    out.push_str("[]");
    out.push(',');
    push_key(out, "policy");
    write_str_iter(
        out,
        std::iter::once(format!("policy-epoch:{}", anchor.policy_epoch)),
    );
    out.push(',');
    push_key(out, "privacy");
    write_str_iter(
        out,
        std::iter::once(format!("privacy-epoch:{}", anchor.privacy_epoch)),
    );
    out.push(',');
    push_key(out, "spatial");
    out.push_str("[]");
    out.push(',');
    push_key(out, "temporal");
    write_str_iter(
        out,
        std::iter::once(format!(
            "anchor:epoch:{}:commit:{}",
            anchor.ledger_epoch, anchor.commit_sequence
        )),
    );
    out.push('}');
    out.push(',');
    // Privacy invariant: NEVER disclose raw statement of a redacted cell.
    push_kv_str(out, "value", cell.disclosable_statement());
    out.push('}');
    Ok(())
}

fn write_state_basis_json(
    out: &mut String,
    basis: &KnowledgeStateBasis,
    device_generation: &str,
    stream_generation: &str,
) -> Result<(), MeaningfulDeltaCodecError> {
    out.push('{');
    match basis {
        KnowledgeStateBasis::Redaction(marker) => {
            push_kv_str(out, "basisKind", "redaction");
            out.push(',');
            push_key(out, "redaction");
            out.push('{');
            push_kv_str(out, "privacyGeneration", marker.privacy_generation.as_str());
            out.push(',');
            push_kv_str(out, "reason", marker.reason.as_str());
            out.push('}');
        }
        KnowledgeStateBasis::Stale(StaleBasis::OlderAnchor { valid_at, current }) => {
            let valid_rec = EvidenceAnchorRecordV1::from_ledger_anchor(
                valid_at,
                device_generation,
                stream_generation,
            )
            .map_err(|e| MeaningfulDeltaCodecError::MalformedPayload(e.to_string()))?;
            let current_rec = EvidenceAnchorRecordV1::from_ledger_anchor(
                current,
                device_generation,
                stream_generation,
            )
            .map_err(|e| MeaningfulDeltaCodecError::MalformedPayload(e.to_string()))?;
            push_kv_str(out, "basisKind", "stale");
            out.push(',');
            push_key(out, "stale");
            out.push('{');
            push_key(out, "current");
            current_rec.write_canonical_json(out);
            out.push(',');
            push_kv_str(out, "staleKind", "older_anchor");
            out.push(',');
            push_key(out, "validAt");
            valid_rec.write_canonical_json(out);
            out.push('}');
        }
        KnowledgeStateBasis::Stale(StaleBasis::OlderGeneration { valid_at, current }) => {
            push_kv_str(out, "basisKind", "stale");
            out.push(',');
            push_key(out, "stale");
            out.push('{');
            push_key(out, "current");
            out.push_str(&current.0.to_string());
            out.push(',');
            push_kv_str(out, "staleKind", "older_generation");
            out.push(',');
            push_key(out, "validAt");
            out.push_str(&valid_at.0.to_string());
            out.push('}');
        }
        KnowledgeStateBasis::Reconciliation(rec) => {
            push_kv_str(out, "basisKind", "reconciliation");
            out.push(',');
            push_key(out, "reconciliation");
            out.push('{');
            push_key(out, "branches");
            write_str_iter(out, rec.branches.iter().map(|b| b.as_str()));
            out.push(',');
            push_kv_str(
                out,
                "unresolvedOutcomeRoot",
                &hex_digest_64(rec.unresolved_outcome_root),
            );
            out.push('}');
        }
        KnowledgeStateBasis::Unknown(reason) => {
            push_kv_str(out, "basisKind", "unknown");
            out.push(',');
            push_key(out, "unknown");
            out.push('{');
            push_kv_str(out, "reason", reason.as_str());
            out.push('}');
        }
    }
    out.push('}');
    Ok(())
}

fn write_silence_certificate_json(out: &mut String, cert: &SilenceCertificate) {
    out.push('{');
    push_key(out, "authorizedDomain");
    write_str_iter(out, cert.authorized_domain.iter().map(String::as_str));
    out.push(',');
    push_kv_str(out, "authorizedGeneration", &cert.authorized_generation);
    out.push(',');
    push_kv_str(out, "basisFrameDigest", &cert.basis_frame_digest.to_text());
    out.push(',');
    push_kv_str(
        out,
        "certificateDigest",
        &cert.certificate_digest().to_text(),
    );
    out.push(',');
    push_kv_str(out, "reason", &cert.reason);
    out.push(',');
    push_kv_str(
        out,
        "resultFrameDigest",
        &cert.result_frame_digest.to_text(),
    );
    out.push(',');
    push_kv_str(out, "selectionWitness", &cert.selection_witness.to_text());
    out.push('}');
}

fn write_contract_basis_json(out: &mut String, basis: &ContractBasis) {
    out.push('{');
    if let Some(nightly) = &basis.accepted_nightly {
        push_kv_str(out, "acceptedNightly", nightly);
        out.push(',');
    }
    push_kv_str(
        out,
        "capabilityRegistryDigest",
        &basis.capability_registry_digest.to_text(),
    );
    out.push(',');
    push_kv_str(
        out,
        "costRegistryDigest",
        &basis.cost_registry_digest.to_text(),
    );
    out.push(',');
    push_kv_str(
        out,
        "errorRegistryDigest",
        &basis.error_registry_digest.to_text(),
    );
    out.push(',');
    push_kv_str(out, "ontologyGenerationId", &basis.ontology_generation_id);
    out.push(',');
    push_kv_str(
        out,
        "operationRegistryDigest",
        &basis.operation_registry_digest.to_text(),
    );
    out.push(',');
    push_kv_str(out, "producerReleaseId", &basis.producer_release_id);
    out.push(',');
    push_kv_str(out, "schema", SCHEMA_CONTRACT_BASIS);
    out.push(',');
    push_kv_str(
        out,
        "schemaCatalogDigest",
        &basis.schema_catalog_digest.to_text(),
    );
    out.push(',');
    push_kv_str(out, "semanticProtocol", &basis.semantic_protocol);
    out.push(',');
    push_kv_str(
        out,
        "viewRegistryDigest",
        &basis.view_registry_digest.to_text(),
    );
    out.push('}');
}

fn parse_contract_basis_json(val: &Value) -> Result<ContractBasis, MeaningfulDeltaCodecError> {
    const ALLOWED: &[&str] = &[
        "schema",
        "semanticProtocol",
        "schemaCatalogDigest",
        "ontologyGenerationId",
        "operationRegistryDigest",
        "viewRegistryDigest",
        "capabilityRegistryDigest",
        "errorRegistryDigest",
        "costRegistryDigest",
        "producerReleaseId",
        "acceptedNightly",
        "compatibilityNotes",
    ];
    let obj = val.object().ok_or_else(|| {
        MeaningfulDeltaCodecError::MalformedPayload("contractBasis must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "contractBasis")?;
    let schema = req_str(obj, "schema")?;
    if schema != SCHEMA_CONTRACT_BASIS {
        return Err(MeaningfulDeltaCodecError::SchemaMismatch {
            expected: SCHEMA_CONTRACT_BASIS,
            observed: schema.to_owned(),
        });
    }
    let semantic_protocol = req_str(obj, "semanticProtocol")?.to_owned();
    if semantic_protocol != CANONICAL_SEMANTIC_PROTOCOL {
        return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "unsupported semanticProtocol '{semantic_protocol}'"
        )));
    }
    let accepted_nightly = match obj.get("acceptedNightly") {
        None | Some(Value::Null) => None,
        Some(Value::Text(s)) if s.len() <= 128 => Some(s.clone()),
        Some(_) => {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(
                "acceptedNightly must be null or string <= 128 bytes".to_owned(),
            ));
        }
    };
    if let Some(notes_val) = obj.get("compatibilityNotes") {
        let notes = notes_val.array().ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(
                "compatibilityNotes must be JSON array".to_owned(),
            )
        })?;
        if notes.len() > 64 {
            return Err(MeaningfulDeltaCodecError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for item in notes {
            let s = item.text().ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload(
                    "compatibilityNotes items must be strings".to_owned(),
                )
            })?;
            if s.is_empty() || s.len() > 1024 || has_forbidden_char(s) {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(
                    "compatibilityNotes item violates length or character bounds".to_owned(),
                ));
            }
        }
    }
    let basis = ContractBasis {
        semantic_protocol,
        schema_catalog_digest: ContentDigest::parse(req_str(obj, "schemaCatalogDigest")?)?,
        ontology_generation_id: req_str(obj, "ontologyGenerationId")?.to_owned(),
        operation_registry_digest: ContentDigest::parse(req_str(obj, "operationRegistryDigest")?)?,
        view_registry_digest: ContentDigest::parse(req_str(obj, "viewRegistryDigest")?)?,
        capability_registry_digest: ContentDigest::parse(req_str(
            obj,
            "capabilityRegistryDigest",
        )?)?,
        error_registry_digest: ContentDigest::parse(req_str(obj, "errorRegistryDigest")?)?,
        cost_registry_digest: ContentDigest::parse(req_str(obj, "costRegistryDigest")?)?,
        producer_release_id: req_str(obj, "producerReleaseId")?.to_owned(),
        accepted_nightly,
    };
    validate_contract_basis(&basis)?;
    Ok(basis)
}

fn parse_evidence_anchor(
    val: &Value,
    field: &str,
) -> Result<LedgerAnchor, MeaningfulDeltaCodecError> {
    let rec = EvidenceAnchorRecordV1::from_json_value(val).map_err(|e| match e {
        DecisionCardError::SchemaMismatch { expected, observed } => {
            MeaningfulDeltaCodecError::SchemaMismatch { expected, observed }
        }
        other => MeaningfulDeltaCodecError::MalformedPayload(format!("{field}: {other}")),
    })?;
    let state_root = ContentDigest::parse(&rec.authority_root)?;
    Ok(LedgerAnchor {
        site_lineage: rec.deployment_id,
        ledger_epoch: rec.observation_epoch,
        commit_sequence: rec.capsule_sequence,
        adapter_registry_epoch: rec.adapter_epoch,
        schema_epoch: rec.schema_epoch,
        policy_epoch: rec.policy_epoch,
        privacy_epoch: rec.privacy_epoch.unwrap_or(1),
        state_root,
    })
}

fn parse_knowledge_cell_json(
    val: &Value,
    idx: usize,
) -> Result<KnowledgeCell, MeaningfulDeltaCodecError> {
    const ALLOWED: &[&str] = &[
        "schema",
        "cellId",
        "subject",
        "predicate",
        "value",
        "knowledgeState",
        "provenanceClass",
        "basisAnchor",
        "sourceGeneration",
        "validity",
        "supportingEvidence",
        "contradictingEvidence",
        "sharedFailureDomains",
        "uncertainty",
        "completeness",
        "decisionRelevance",
        "explanationHandle",
        "expiresAtNs",
        "hypothesisDisposition",
        "stateBasis",
    ];
    let ctx = format!("changedCells[{idx}]");
    let obj = val.object().ok_or_else(|| {
        MeaningfulDeltaCodecError::MalformedPayload(format!("{ctx} must be object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, &ctx)?;

    let schema = req_str(obj, "schema")?;
    if schema != KnowledgeCell::SCHEMA {
        return Err(MeaningfulDeltaCodecError::SchemaMismatch {
            expected: KnowledgeCell::SCHEMA,
            observed: schema.to_owned(),
        });
    }
    let claim_id = req_bounded_id(obj, "cellId")?;
    let subject = req_str(obj, "subject")?;
    let predicate = req_str(obj, "predicate")?;
    if subject.is_empty()
        || subject.len() > 1024
        || has_forbidden_char(subject)
        || predicate.is_empty()
        || predicate.len() > 1024
        || has_forbidden_char(predicate)
    {
        return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{ctx} subject/predicate violates length or character bounds"
        )));
    }
    let statement = match obj.get("value") {
        Some(Value::Text(s)) => {
            if s.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(s) {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.value violates length or character bounds"
                )));
            }
            s.clone()
        }
        Some(_) => {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{ctx}.value must be a statement string"
            )));
        }
        None => {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{ctx} missing value statement"
            )));
        }
    };
    let knowledge_state = KnowledgeState::from_name(req_str(obj, "knowledgeState")?)?;
    let provenance = ProvenanceClass::from_name(req_str(obj, "provenanceClass")?)?;

    // Validate required structural sub-objects per agent_knowledge_cell.v1.json.
    let _ = parse_evidence_anchor(
        obj.get("basisAnchor").ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!("{ctx} missing basisAnchor"))
        })?,
        &format!("{ctx}.basisAnchor"),
    )?;
    validate_cell_validity(
        obj.get("validity").ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!("{ctx} missing validity"))
        })?,
        &ctx,
    )?;
    validate_cell_uncertainty(
        obj.get("uncertainty").ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!("{ctx} missing uncertainty"))
        })?,
        &ctx,
    )?;
    validate_cell_completeness(req_str(obj, "completeness")?, &ctx)?;
    validate_cell_decision_relevance(
        obj.get("decisionRelevance").ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!("{ctx} missing decisionRelevance"))
        })?,
        &ctx,
    )?;

    if let Some(sg) = obj.get("sourceGeneration") {
        let s = sg.text().ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{ctx}.sourceGeneration must be string"
            ))
        })?;
        if !is_schema_token(s) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{ctx}.sourceGeneration fails pattern"
            )));
        }
    }
    if let Some(eh) = obj.get("explanationHandle") {
        let s = eh.text().ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{ctx}.explanationHandle must be string"
            ))
        })?;
        if !is_schema_token(s) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{ctx}.explanationHandle fails pattern"
            )));
        }
    }
    if let Some(sfd) = obj.get("sharedFailureDomains") {
        let arr = sfd.array().ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{ctx}.sharedFailureDomains must be array"
            ))
        })?;
        if arr.len() > 1024 {
            return Err(MeaningfulDeltaCodecError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for (s_idx, item) in arr.iter().enumerate() {
            let s = item.text().ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.sharedFailureDomains[{s_idx}] must be string"
                ))
            })?;
            if s.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(s) {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.sharedFailureDomains[{s_idx}] violates length or character bounds"
                )));
            }
        }
    }

    let evidence = req_digest_array(obj, "supportingEvidence")?;
    let contradictions = req_digest_array(obj, "contradictingEvidence")?;
    let valid_until = match obj.get("expiresAtNs") {
        None | Some(Value::Null) => None,
        Some(Value::Number(raw)) => {
            let n = raw.parse::<u64>().map_err(|_| {
                MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.expiresAtNs must be non-negative integer"
                ))
            })?;
            Some(TimestampNs(i128::from(n)))
        }
        Some(_) => {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{ctx}.expiresAtNs must be integer or null"
            )));
        }
    };
    let hypothesis = match obj.get("hypothesisDisposition") {
        None => None,
        Some(val) => {
            let s = val.text().ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.hypothesisDisposition must be string"
                ))
            })?;
            Some(HypothesisDisposition::from_name(s)?)
        }
    };
    let state_basis = match obj.get("stateBasis") {
        None => None,
        Some(val) => Some(parse_state_basis_json(val, &ctx)?),
    };

    if knowledge_state == KnowledgeState::Redacted && statement != REDACTED_STATEMENT_MARKER {
        return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{ctx}: redacted cell value must be REDACTED_STATEMENT_MARKER"
        )));
    }

    let cell = KnowledgeCell::new(KnowledgeCellParams {
        claim_id,
        statement,
        knowledge_state,
        provenance,
        hypothesis,
        evidence,
        contradictions,
        valid_until,
        state_basis,
    })?;
    Ok(cell)
}

fn validate_cell_validity(val: &Value, ctx: &str) -> Result<(), MeaningfulDeltaCodecError> {
    const ALLOWED: &[&str] = &[
        "temporal",
        "spatial",
        "policy",
        "model",
        "privacy",
        "invalidators",
    ];
    let obj = val.object().ok_or_else(|| {
        MeaningfulDeltaCodecError::MalformedPayload(format!("{ctx}.validity must be object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, &format!("{ctx}.validity"))?;
    for req in ["temporal", "spatial", "policy", "model", "privacy"] {
        let arr = req_array(obj, req)?;
        if arr.len() > 256 {
            return Err(MeaningfulDeltaCodecError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for item in arr {
            let s = item.text().ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.validity.{req} items must be string"
                ))
            })?;
            if s.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(s) {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.validity.{req} item violates length or character bounds"
                )));
            }
        }
    }
    if let Some(inv_val) = obj.get("invalidators") {
        let arr = inv_val.array().ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{ctx}.validity.invalidators must be array"
            ))
        })?;
        if arr.len() > 1024 {
            return Err(MeaningfulDeltaCodecError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for item in arr {
            let s = item.text().ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.validity.invalidators items must be string"
                ))
            })?;
            if s.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(s) {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.validity.invalidators item violates length or character bounds"
                )));
            }
        }
    }
    Ok(())
}

fn validate_cell_uncertainty(val: &Value, ctx: &str) -> Result<(), MeaningfulDeltaCodecError> {
    let obj = val.object().ok_or_else(|| {
        MeaningfulDeltaCodecError::MalformedPayload(format!("{ctx}.uncertainty must be object"))
    })?;
    let kind = req_str(obj, "kind")?;
    if !matches!(
        kind,
        "none" | "interval" | "distribution" | "set" | "qualitative" | "unknown"
    ) {
        return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{ctx}.uncertainty.kind '{kind}' invalid"
        )));
    }
    let lower = parse_opt_finite_f64(obj.get("lower"), &format!("{ctx}.uncertainty.lower"))?;
    let upper = parse_opt_finite_f64(obj.get("upper"), &format!("{ctx}.uncertainty.upper"))?;
    if let (Some(lo), Some(hi)) = (lower, upper)
        && lo > hi
    {
        return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{ctx}.uncertainty lower ({lo}) exceeds upper ({hi})"
        )));
    }
    if let Some(cal_val) = obj.get("calibrationId") {
        match cal_val {
            Value::Null => {}
            Value::Text(s) => {
                if s.len() > MAX_DELTA_ID_BYTES || has_forbidden_char(s) {
                    return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                        "{ctx}.uncertainty.calibrationId violates length or character bounds"
                    )));
                }
            }
            _ => {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.uncertainty.calibrationId must be string or null"
                )));
            }
        }
    }
    Ok(())
}

fn parse_opt_finite_f64(
    val: Option<&Value>,
    field: &str,
) -> Result<Option<f64>, MeaningfulDeltaCodecError> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(raw)) => {
            let n = raw.parse::<f64>().map_err(|_| {
                MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{field} must be a valid JSON number"
                ))
            })?;
            if !n.is_finite() {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{field} must be finite"
                )));
            }
            Ok(Some(n))
        }
        Some(_) => Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{field} must be number or null"
        ))),
    }
}

fn validate_cell_completeness(val: &str, ctx: &str) -> Result<(), MeaningfulDeltaCodecError> {
    if !matches!(
        val,
        "complete_for_domain" | "bounded_partial" | "uncertified" | "not_applicable"
    ) {
        return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{ctx}.completeness '{val}' invalid"
        )));
    }
    Ok(())
}

fn validate_cell_decision_relevance(
    val: &Value,
    ctx: &str,
) -> Result<(), MeaningfulDeltaCodecError> {
    const ALLOWED: &[&str] = &["missions", "canChangeAction", "priorityClass", "reason"];
    let obj = val.object().ok_or_else(|| {
        MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{ctx}.decisionRelevance must be object"
        ))
    })?;
    reject_unknown_keys(obj, ALLOWED, &format!("{ctx}.decisionRelevance"))?;
    let missions = req_array(obj, "missions")?;
    if missions.len() > 256 {
        return Err(MeaningfulDeltaCodecError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    for m in missions {
        if m.text()
            .is_none_or(|s| s.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(s))
        {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{ctx}.decisionRelevance.missions items must be string <= 4096 bytes without forbidden characters"
            )));
        }
    }
    if obj
        .get("canChangeAction")
        .and_then(Value::boolean)
        .is_none()
    {
        return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{ctx}.decisionRelevance.canChangeAction must be boolean"
        )));
    }
    let pclass = req_str(obj, "priorityClass")?;
    if DeltaPriority::parse(pclass).is_none() {
        return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{ctx}.decisionRelevance.priorityClass '{pclass}' invalid"
        )));
    }
    if let Some(reason_val) = obj.get("reason") {
        let r = reason_val.text().ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{ctx}.decisionRelevance.reason must be string"
            ))
        })?;
        if r.is_empty() || r.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(r) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{ctx}.decisionRelevance.reason violates length or character bounds"
            )));
        }
    }
    Ok(())
}

fn parse_state_basis_json(
    val: &Value,
    ctx: &str,
) -> Result<KnowledgeStateBasis, MeaningfulDeltaCodecError> {
    const ALLOWED: &[&str] = &[
        "basisKind",
        "redaction",
        "stale",
        "reconciliation",
        "unknown",
    ];
    let obj = val.object().ok_or_else(|| {
        MeaningfulDeltaCodecError::MalformedPayload(format!("{ctx}.stateBasis must be object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, &format!("{ctx}.stateBasis"))?;
    let kind = req_str(obj, "basisKind")?;
    if obj.len() != 2 || !obj.contains_key(kind) {
        return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{ctx}.stateBasis must contain only 'basisKind' and the matching '{kind}' payload"
        )));
    }
    match kind {
        "redaction" => {
            let sub = obj
                .get("redaction")
                .and_then(Value::object)
                .ok_or_else(|| {
                    MeaningfulDeltaCodecError::MalformedPayload(format!(
                        "{ctx}.stateBasis missing redaction object"
                    ))
                })?;
            reject_unknown_keys(
                sub,
                &["reason", "privacyGeneration"],
                "stateBasis.redaction",
            )?;
            let reason = RedactionReason::from_name(req_str(sub, "reason")?)?;
            let pg_str = req_str(sub, "privacyGeneration")?;
            if !is_schema_token(pg_str) {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.stateBasis.redaction.privacyGeneration fails pattern"
                )));
            }
            let privacy_generation = PrivacyGeneration::parse(pg_str.to_owned())?;
            Ok(KnowledgeStateBasis::Redaction(RedactionMarker {
                reason,
                privacy_generation,
            }))
        }
        "stale" => {
            let sub = obj.get("stale").and_then(Value::object).ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.stateBasis missing stale object"
                ))
            })?;
            reject_unknown_keys(
                sub,
                &["staleKind", "validAt", "current"],
                "stateBasis.stale",
            )?;
            let stale_kind = req_str(sub, "staleKind")?;
            let valid_at_val = sub.get("validAt").ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.stateBasis.stale missing validAt"
                ))
            })?;
            let current_val = sub.get("current").ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.stateBasis.stale missing current"
                ))
            })?;
            let basis = match stale_kind {
                "older_anchor" => StaleBasis::OlderAnchor {
                    valid_at: Box::new(parse_evidence_anchor(valid_at_val, "stale.validAt")?),
                    current: Box::new(parse_evidence_anchor(current_val, "stale.current")?),
                },
                "older_generation" => StaleBasis::OlderGeneration {
                    valid_at: Generation(parse_json_u64(valid_at_val, "stale.validAt")?),
                    current: Generation(parse_json_u64(current_val, "stale.current")?),
                },
                other => {
                    return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                        "{ctx}.stateBasis.stale.staleKind '{other}' invalid"
                    )));
                }
            };
            basis.validate()?;
            Ok(KnowledgeStateBasis::Stale(basis))
        }
        "reconciliation" => {
            let sub = obj
                .get("reconciliation")
                .and_then(Value::object)
                .ok_or_else(|| {
                    MeaningfulDeltaCodecError::MalformedPayload(format!(
                        "{ctx}.stateBasis missing reconciliation object"
                    ))
                })?;
            reject_unknown_keys(
                sub,
                &["unresolvedOutcomeRoot", "branches"],
                "stateBasis.reconciliation",
            )?;
            let hex_root = req_str(sub, "unresolvedOutcomeRoot")?;
            if !is_lower_hex_64(hex_root) {
                return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.stateBasis.reconciliation.unresolvedOutcomeRoot must be 64 lower-hex chars"
                )));
            }
            let unresolved_outcome_root = ContentDigest::parse(format!("sha256:{hex_root}"))?;
            let branches_arr = req_array(sub, "branches")?;
            if !(2..=3).contains(&branches_arr.len()) {
                return Err(MeaningfulDeltaCodecError::Contract(
                    ContractError::ReconciliationBranchesIncomplete,
                ));
            }
            let mut branches = BTreeSet::new();
            for item in branches_arr {
                let s = item.text().ok_or_else(|| {
                    MeaningfulDeltaCodecError::MalformedPayload(format!(
                        "{ctx}.stateBasis.reconciliation.branches items must be string"
                    ))
                })?;
                let b = ReconciliationBranch::from_name(s)?;
                if !branches.insert(b) {
                    return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                        "{ctx}.stateBasis.reconciliation.branches duplicate '{s}'"
                    )));
                }
            }
            let rec = ReconciliationBasis {
                unresolved_outcome_root,
                branches,
            };
            rec.validate()?;
            Ok(KnowledgeStateBasis::Reconciliation(rec))
        }
        "unknown" => {
            let sub = obj.get("unknown").and_then(Value::object).ok_or_else(|| {
                MeaningfulDeltaCodecError::MalformedPayload(format!(
                    "{ctx}.stateBasis missing unknown object"
                ))
            })?;
            reject_unknown_keys(sub, &["reason"], "stateBasis.unknown")?;
            let reason = UnknownReason::from_name(req_str(sub, "reason")?)?;
            Ok(KnowledgeStateBasis::Unknown(reason))
        }
        other => Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{ctx}.stateBasis.basisKind '{other}' invalid"
        ))),
    }
}

fn parse_silence_certificate_json(
    val: &Value,
) -> Result<SilenceCertificate, MeaningfulDeltaCodecError> {
    let obj = val.object().ok_or_else(|| {
        MeaningfulDeltaCodecError::MalformedPayload(
            "silenceCertificate must be JSON object or null".to_owned(),
        )
    })?;
    let basis_frame_digest = ContentDigest::parse(req_str(obj, "basisFrameDigest")?)?;
    let result_frame_digest = ContentDigest::parse(req_str(obj, "resultFrameDigest")?)?;
    let selection_witness = ContentDigest::parse(req_str(obj, "selectionWitness")?)?;
    let dom_arr = req_array(obj, "authorizedDomain")?;
    if dom_arr.is_empty() || dom_arr.len() > MAX_DELTA_LIST_ITEMS {
        return Err(MeaningfulDeltaCodecError::MalformedPayload(
            "silenceCertificate.authorizedDomain must have 1..=4096 entries".to_owned(),
        ));
    }
    let mut authorized_domain = BTreeSet::new();
    for item in dom_arr {
        let s = item.text().ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(
                "silenceCertificate.authorizedDomain items must be strings".to_owned(),
            )
        })?;
        if s.is_empty() || s.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(s) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(
                "invalid silenceCertificate.authorizedDomain entry".to_owned(),
            ));
        }
        if !authorized_domain.insert(s.to_owned()) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "duplicate silenceCertificate.authorizedDomain entry '{s}'"
            )));
        }
    }
    let authorized_generation = req_bounded_id(obj, "authorizedGeneration")?;
    let reason = req_str(obj, "reason")?.to_owned();
    if reason.is_empty() || reason.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(&reason) {
        return Err(MeaningfulDeltaCodecError::MalformedPayload(
            "invalid silenceCertificate.reason".to_owned(),
        ));
    }
    let cert = SilenceCertificate {
        basis_frame_digest,
        result_frame_digest,
        selection_witness,
        authorized_domain,
        authorized_generation,
        reason,
    };
    cert.validate()?;
    if let Some(cd_val) = obj.get("certificateDigest") {
        let cd_str = cd_val.text().ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(
                "silenceCertificate.certificateDigest must be string".to_owned(),
            )
        })?;
        let declared = ContentDigest::parse(cd_str)?;
        if declared != cert.certificate_digest() {
            return Err(MeaningfulDeltaCodecError::ChecksumMismatch);
        }
    }
    Ok(cert)
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), MeaningfulDeltaCodecError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "unknown property '{k}' in {context} (additionalProperties: false)"
            )));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, MeaningfulDeltaCodecError> {
    obj.get(key)
        .ok_or_else(|| MeaningfulDeltaCodecError::MalformedPayload(format!("missing {key}")))?
        .text()
        .ok_or_else(|| MeaningfulDeltaCodecError::MalformedPayload(format!("{key} must be string")))
}

fn req_bounded_id(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<String, MeaningfulDeltaCodecError> {
    let s = req_str(obj, key)?;
    if s.is_empty() || s.len() > MAX_DELTA_ID_BYTES || has_forbidden_char(s) {
        return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{key} length must be 1..={MAX_DELTA_ID_BYTES} without forbidden characters"
        )));
    }
    Ok(s.to_owned())
}

fn req_array<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a [Value], MeaningfulDeltaCodecError> {
    obj.get(key)
        .ok_or_else(|| MeaningfulDeltaCodecError::MalformedPayload(format!("missing {key}")))?
        .array()
        .ok_or_else(|| MeaningfulDeltaCodecError::MalformedPayload(format!("{key} must be array")))
}

fn req_digest_array(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<Vec<ContentDigest>, MeaningfulDeltaCodecError> {
    let arr = req_array(obj, key)?;
    if arr.len() > MAX_DELTA_LIST_ITEMS {
        return Err(MeaningfulDeltaCodecError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.text().ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!("{key}[{idx}] must be string"))
        })?;
        if !is_schema_token(s) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{key}[{idx}] fails token pattern"
            )));
        }
        out.push(ContentDigest::parse(s)?);
    }
    Ok(out)
}

fn req_unique_nonempty_str_vec(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<Vec<String>, MeaningfulDeltaCodecError> {
    let arr = req_array(obj, key)?;
    if arr.len() > MAX_DELTA_LIST_ITEMS {
        return Err(MeaningfulDeltaCodecError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.text().ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!("{key}[{idx}] must be string"))
        })?;
        if s.is_empty() || s.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(s) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{key}[{idx}] violates length or character bounds"
            )));
        }
        if !seen.insert(s) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "duplicate item '{s}' in {key} (uniqueItems: true)"
            )));
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

fn req_bounded_str_vec(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<Vec<String>, MeaningfulDeltaCodecError> {
    let val = obj
        .get(key)
        .ok_or_else(|| MeaningfulDeltaCodecError::MalformedPayload(format!("missing {key}")))?;
    parse_bounded_str_array(val, key)
}

fn parse_bounded_str_array(
    val: &Value,
    key: &str,
) -> Result<Vec<String>, MeaningfulDeltaCodecError> {
    let arr = val.array().ok_or_else(|| {
        MeaningfulDeltaCodecError::MalformedPayload(format!("{key} must be array"))
    })?;
    if arr.len() > MAX_DELTA_LIST_ITEMS {
        return Err(MeaningfulDeltaCodecError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.text().ok_or_else(|| {
            MeaningfulDeltaCodecError::MalformedPayload(format!("{key}[{idx}] must be string"))
        })?;
        if s.len() > MAX_DELTA_ITEM_BYTES || has_forbidden_char(s) {
            return Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
                "{key}[{idx}] violates length or character bounds"
            )));
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

fn opt_u64(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<Option<u64>, MeaningfulDeltaCodecError> {
    match obj.get(key) {
        None => Ok(None),
        Some(val) => Ok(Some(parse_json_u64(val, key)?)),
    }
}

fn parse_json_u64(val: &Value, key: &str) -> Result<u64, MeaningfulDeltaCodecError> {
    match val {
        Value::Number(raw) => raw.parse::<u64>().map_err(|_| {
            MeaningfulDeltaCodecError::MalformedPayload(format!("{key} must be unsigned integer"))
        }),
        _ => Err(MeaningfulDeltaCodecError::MalformedPayload(format!(
            "{key} must be integer"
        ))),
    }
}

fn push_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_key(out: &mut String, key: &str) {
    push_escaped_str(out, key);
    out.push(':');
}

fn push_kv_str(out: &mut String, key: &str, val: &str) {
    push_key(out, key);
    push_escaped_str(out, val);
}

fn write_str_iter<S: AsRef<str>>(out: &mut String, items: impl Iterator<Item = S>) {
    out.push('[');
    for (idx, item) in items.enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_escaped_str(out, item.as_ref());
    }
    out.push(']');
}

fn write_sorted_str_slice(out: &mut String, values: &[String]) {
    let mut sorted = values.to_vec();
    sorted.sort();
    sorted.dedup();
    write_str_iter(out, sorted.iter().map(String::as_str));
}
