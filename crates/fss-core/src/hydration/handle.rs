use super::*;

/// Inputs used to publish one versioned descriptor for an immutable semantic subject.
#[derive(Clone, Debug, PartialEq)]
pub struct SemanticHandleSpec {
    /// Exact semantic contract universe.
    pub contract_basis: ContractBasis,
    /// Authority anchor of this descriptor revision.
    pub anchor: LedgerAnchor,
    /// Stable canonical subject identity.
    pub subject_id: String,
    /// Digest of the exact subject bytes or canonical semantic object.
    pub subject_digest: ContentDigest,
    /// Registered semantic type.
    pub semantic_type: String,
    /// Stable source identity.
    pub source_id: String,
    /// Optional conservative capture interval.
    pub capture_interval: Option<CaptureInterval>,
    /// Optional spatial or graph scope.
    pub spatial_scope: Option<String>,
    /// Privacy class independently authorized at hydration time.
    pub privacy_class: String,
    /// Privacy or derivation transform already applied to this exact subject.
    pub applied_transform: Option<String>,
    /// Current availability of this exact subject.
    pub availability: HandleAvailability,
    /// Time after which this descriptor must return an expired state.
    pub retention_until: TimestampNs,
    /// Contiguous levels published for this subject.
    pub levels: BTreeSet<HydrationLevel>,
    /// Capability IDs required at each level.
    pub required_capabilities: BTreeMap<HydrationLevel, BTreeSet<String>>,
    /// Conservative full resource cost at each level.
    pub estimated_costs: BTreeMap<HydrationLevel, BudgetVector>,
    /// H4 access policy.
    pub laboratory_access: LaboratoryAccess,
    /// Capability required for debugging H4, when supported.
    pub debug_capability: Option<String>,
    /// Stable handles for derivative subjects, never replacement bindings.
    pub derivative_handles: BTreeSet<String>,
    /// Deterministic publication time.
    pub published_at: TimestampNs,
}

/// Stable semantic handle whose identity never rebinds across descriptor revisions.
#[derive(Clone, Debug, PartialEq)]
pub struct SemanticHandle {
    /// Content-derived identity of the immutable subject.
    pub handle_id: String,
    /// Exact semantic contract universe.
    pub contract_basis: ContractBasis,
    /// Authority anchor of this descriptor revision.
    pub anchor: LedgerAnchor,
    /// Stable canonical subject identity.
    pub subject_id: String,
    /// Digest of the exact subject bytes or canonical semantic object.
    pub subject_digest: ContentDigest,
    /// Registered semantic type.
    pub semantic_type: String,
    /// Stable source identity.
    pub source_id: String,
    /// Optional conservative capture interval.
    pub capture_interval: Option<CaptureInterval>,
    /// Optional spatial or graph scope.
    pub spatial_scope: Option<String>,
    /// Privacy class independently authorized at hydration time.
    pub privacy_class: String,
    /// Privacy or derivation transform already applied to this exact subject.
    pub applied_transform: Option<String>,
    /// Current availability of this exact subject.
    pub availability: HandleAvailability,
    /// Time after which this descriptor must return an expired state.
    pub retention_until: TimestampNs,
    /// Contiguous levels published for this subject.
    pub levels: BTreeSet<HydrationLevel>,
    /// Capability IDs required at each level.
    pub required_capabilities: BTreeMap<HydrationLevel, BTreeSet<String>>,
    /// Conservative full resource cost at each level.
    pub estimated_costs: BTreeMap<HydrationLevel, BudgetVector>,
    /// H4 access policy.
    pub laboratory_access: LaboratoryAccess,
    /// Capability required for debugging H4, when supported.
    pub debug_capability: Option<String>,
    /// Stable handles for derivative subjects, never replacement bindings.
    pub derivative_handles: BTreeSet<String>,
    /// Deterministic publication time.
    pub published_at: TimestampNs,
    /// Digest of the complete descriptor revision.
    pub descriptor_digest: ContentDigest,
}

impl SemanticHandle {
    /// Registered schema identity (registries/SCHEMAS.md row
    /// SCHEMA-AGENT-HANDLE-001; mirrors `schemas/semantic_handle.v1.json`).
    pub const SCHEMA: &'static str = "fss.semantic_handle.v1";

    /// Publishes a validated descriptor while deriving its immutable handle identity.
    pub fn publish(spec: SemanticHandleSpec) -> Result<Self, HydrationError> {
        let mut handle = Self {
            handle_id: String::new(),
            contract_basis: spec.contract_basis,
            anchor: spec.anchor,
            subject_id: spec.subject_id,
            subject_digest: spec.subject_digest,
            semantic_type: spec.semantic_type,
            source_id: spec.source_id,
            capture_interval: spec.capture_interval,
            spatial_scope: spec.spatial_scope,
            privacy_class: spec.privacy_class,
            applied_transform: spec.applied_transform,
            availability: spec.availability,
            retention_until: spec.retention_until,
            levels: spec.levels,
            required_capabilities: spec.required_capabilities,
            estimated_costs: spec.estimated_costs,
            laboratory_access: spec.laboratory_access,
            debug_capability: spec.debug_capability,
            derivative_handles: spec.derivative_handles,
            published_at: spec.published_at,
            descriptor_digest: ContentDigest::sha256(b"unpublished-semantic-handle"),
        };
        handle.validate_body()?;
        handle.handle_id = format!("semantic-handle:{}", handle.identity_digest());
        handle.descriptor_digest = handle.computed_descriptor_digest();
        Ok(handle)
    }

    /// Recomputes the immutable identity core shared by every descriptor revision.
    #[must_use]
    pub fn identity_digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.semantic_handle_identity.v1");
        encoder.text(&self.subject_id);
        encoder.digest(self.subject_digest);
        encoder.text(&self.semantic_type);
        encoder.text(&self.source_id);
        encode_optional_interval(self.capture_interval, &mut encoder);
        encode_optional_text(self.spatial_scope.as_deref(), &mut encoder);
        encode_optional_text(self.applied_transform.as_deref(), &mut encoder);
        ContentDigest::sha256(&encoder.finish())
    }

    /// Recomputes the complete descriptor digest with identity digests omitted.
    #[must_use]
    pub fn computed_descriptor_digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        self.encode_descriptor_body(&mut encoder);
        ContentDigest::sha256(&encoder.finish())
    }

    /// Verifies stable identity and complete descriptor integrity.
    pub fn verify(&self) -> Result<(), HydrationError> {
        self.validate_body()?;
        if self.handle_id != format!("semantic-handle:{}", self.identity_digest()) {
            return Err(HydrationError::HandleRebound);
        }
        if self.descriptor_digest != self.computed_descriptor_digest() {
            return Err(ContractError::DigestMismatch.into());
        }
        Ok(())
    }

    /// Extracts the H0 identity representation for this semantic handle.
    pub fn to_h0_identity(&self) -> Result<H0Identity, HydrationError> {
        H0Identity::from_semantic_handle(self)
    }

    /// Materializes an H1 semantic synopsis from this published handle.
    pub fn to_h1_synopsis(
        &self,
        content: H1ContentSpec,
    ) -> Result<H1SemanticSynopsis, HydrationError> {
        H1SemanticSynopsis::from_semantic_handle(self, content)
    }

    /// Materializes an H2 decision artifact from this semantic handle.
    pub fn to_h2_decision_artifact(
        &self,
        artifact_kind: DecisionArtifactKind,
        payload: Vec<u8>,
        retained_provenance: RetainedProvenance,
        applied_redaction_transform: impl Into<String>,
        authorization_grant_id: impl Into<String>,
        completeness: Completeness,
    ) -> Result<H2DecisionArtifact, HydrationError> {
        H2DecisionArtifact::from_semantic_handle(
            self,
            artifact_kind,
            payload,
            retained_provenance,
            applied_redaction_transform,
            authorization_grant_id,
            completeness,
        )
    }

    /// Returns the maximum published hydration level.
    #[must_use]
    pub fn maximum_level(&self) -> Option<HydrationLevel> {
        self.levels.last().copied()
    }

    /// Extracts and delivers a validated H4 laboratory expansion for this semantic handle.
    pub fn to_h4_laboratory_expansion(
        &self,
        request: &HydrationRequest,
        now: TimestampNs,
        expansion: &H4LaboratoryExpansion,
    ) -> Result<HydrationArtifact, HydrationError> {
        if !self.levels.contains(&HydrationLevel::H4) {
            return Err(HydrationError::LevelUnavailable);
        }

        // Package artifact preserving the handle's applied transform and validate via validate_delivery
        let artifact = expansion.to_hydration_artifact(self.applied_transform.clone())?;
        request.validate_delivery(self, &artifact, now)?;
        Ok(artifact)
    }

    /// Returns the conservative cost of one exact level.
    #[must_use]
    pub fn estimated_cost(&self, level: HydrationLevel) -> Option<BudgetVector> {
        self.estimated_costs.get(&level).copied()
    }

    /// Returns the exact capabilities required for one level.
    #[must_use]
    pub fn capabilities_for(&self, level: HydrationLevel) -> Option<&BTreeSet<String>> {
        self.required_capabilities.get(&level)
    }

    /// Returns a digest of the published ladder policy without artifact payloads.
    #[must_use]
    pub fn ladder_policy_digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.semantic_handle_ladder_policy.v1");
        encoder.text(&self.handle_id);
        encoder.digest(self.descriptor_digest);
        encode_levels(&self.levels, &mut encoder);
        encode_capability_map(&self.required_capabilities, &mut encoder);
        encode_cost_map(&self.estimated_costs, &mut encoder);
        self.laboratory_access.encode_canonical(&mut encoder);
        encode_optional_text(self.debug_capability.as_deref(), &mut encoder);
        ContentDigest::sha256(&encoder.finish())
    }

    fn validate_body(&self) -> Result<(), HydrationError> {
        if self.contract_basis.semantic_protocol != "fss/1"
            || !valid_text(&self.subject_id)
            || !valid_text(&self.semantic_type)
            || !valid_text(&self.source_id)
            || !valid_text(&self.privacy_class)
            || self
                .spatial_scope
                .as_deref()
                .is_some_and(|value| !valid_text(value))
            || self
                .applied_transform
                .as_deref()
                .is_some_and(|value| !valid_text(value))
            || self
                .debug_capability
                .as_deref()
                .is_some_and(|value| !valid_text(value))
            || self.retention_until <= self.published_at
            || self
                .derivative_handles
                .iter()
                .any(|value| !valid_text(value))
            || self.subject_digest.bytes() == [0u8; 32]
            || self.anchor.state_root.is_laboratory()
            || self
                .capture_interval
                .is_some_and(|ci| ci.earliest > ci.latest)
        {
            return Err(ContractError::EvidenceRequired.into());
        }
        validate_contiguous_levels(&self.levels)?;
        if self
            .required_capabilities
            .keys()
            .copied()
            .collect::<BTreeSet<_>>()
            != self.levels
            || self
                .estimated_costs
                .keys()
                .copied()
                .collect::<BTreeSet<_>>()
                != self.levels
            || self
                .required_capabilities
                .values()
                .flatten()
                .any(|value| !valid_text(value))
            || self.estimated_costs.values().any(|cost| !cost.is_valid())
        {
            return Err(ContractError::NonCanonicalOrdering.into());
        }
        let has_h4 = self.levels.contains(&HydrationLevel::H4);
        if !has_h4 && self.subject_digest.is_laboratory() {
            return Err(ContractError::ProhibitedEvidencePromotion.into());
        }
        match self.laboratory_access {
            LaboratoryAccess::Unavailable => {
                if has_h4 || self.debug_capability.is_some() {
                    return Err(HydrationError::LaboratoryGrantRequired);
                }
            }
            LaboratoryAccess::QualificationOnly => {
                if !has_h4 || self.debug_capability.is_some() {
                    return Err(HydrationError::LaboratoryGrantRequired);
                }
            }
            LaboratoryAccess::QualificationOrDebugGrant => {
                if !has_h4 || self.debug_capability.is_none() {
                    return Err(HydrationError::LaboratoryGrantRequired);
                }
            }
        }
        Ok(())
    }

    fn encode_descriptor_body(&self, encoder: &mut CanonicalEncoder) {
        encoder.text("fss.semantic_handle_descriptor.v1");
        encoder.text(&self.handle_id);
        self.contract_basis.encode_canonical(encoder);
        self.anchor.encode_canonical(encoder);
        encoder.text(&self.subject_id);
        encoder.digest(self.subject_digest);
        encoder.text(&self.semantic_type);
        encoder.text(&self.source_id);
        encode_optional_interval(self.capture_interval, encoder);
        encode_optional_text(self.spatial_scope.as_deref(), encoder);
        encoder.text(&self.privacy_class);
        encode_optional_text(self.applied_transform.as_deref(), encoder);
        self.availability.encode_canonical(encoder);
        self.retention_until.encode_canonical(encoder);
        encode_levels(&self.levels, encoder);
        encode_capability_map(&self.required_capabilities, encoder);
        encode_cost_map(&self.estimated_costs, encoder);
        self.laboratory_access.encode_canonical(encoder);
        encode_optional_text(self.debug_capability.as_deref(), encoder);
        encode_text_set(&self.derivative_handles, encoder);
        self.published_at.encode_canonical(encoder);
    }
}

impl CanonicalEncode for SemanticHandle {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.encode_descriptor_body(encoder);
        encoder.digest(self.descriptor_digest);
    }
}
