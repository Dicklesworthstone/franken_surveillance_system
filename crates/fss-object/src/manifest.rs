//! Canonical root-manifest representation.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest, EvidenceAnchorRecordV1,
    TransferManifestChildV1, TransferManifestError, TransferManifestV1,
};

use crate::{MAX_MANIFEST_CHILDREN, MAX_MANIFEST_KIND_BYTES, ObjectError};

/// Immutable root manifest whose identity is the SHA-256 of its canonical bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectManifest {
    kind: String,
    children: Vec<ContentDigest>,
    metadata_digest: Option<ContentDigest>,
    root: ContentDigest,
}

impl ObjectManifest {
    /// Creates a canonical manifest with validated unique children and canonical sorting.
    ///
    /// A metadata digest is a custody-bearing reference, not merely an identity decoration, so it
    /// is also inserted into the canonical child closure. It remains separately encoded to retain
    /// its typed role. Duplicate children are rejected with [`ObjectError::DuplicateChild`].
    /// Input is consumed only through the first excess child; an oversized or infinite iterator
    /// cannot allocate an unbounded collection. The excess count is the observed lower bound,
    /// not a claim to have exhausted an arbitrarily large source iterator.
    pub fn new(
        kind: impl Into<String>,
        children: impl IntoIterator<Item = ContentDigest>,
        metadata_digest: Option<ContentDigest>,
    ) -> Result<Self, ObjectError> {
        let kind = kind.into();
        if kind.is_empty() || kind.len() > MAX_MANIFEST_KIND_BYTES {
            return Err(ObjectError::InvalidManifestKind);
        }
        let maximum_input = MAX_MANIFEST_CHILDREN - usize::from(metadata_digest.is_some());
        let mut input_children = Vec::new();
        // Do not collect before checking the bound, or reserve from an untrusted size hint.
        // Retain at most maximum_input digests and inspect only one additional item.
        for child in children {
            if input_children.len() == maximum_input {
                return Err(ObjectError::ManifestChildren {
                    count: MAX_MANIFEST_CHILDREN + 1,
                    maximum: MAX_MANIFEST_CHILDREN,
                });
            }
            input_children.push(child);
        }
        let mut seen = BTreeSet::new();
        for child in &input_children {
            if !seen.insert(*child) {
                return Err(ObjectError::DuplicateChild(*child));
            }
        }
        if let Some(metadata) = metadata_digest
            && !seen.insert(metadata)
        {
            return Err(ObjectError::DuplicateChild(metadata));
        }
        let mut children = input_children;
        if let Some(metadata) = metadata_digest {
            children.push(metadata);
        }
        children.sort_unstable();
        let mut manifest = Self {
            kind,
            children,
            metadata_digest,
            root: ContentDigest::sha256(b"unpublished-manifest"),
        };
        manifest.root = ContentDigest::sha256(&manifest.canonical_bytes());
        Ok(manifest)
    }

    /// Decodes a canonical object manifest from its exact canonical byte serialization.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ObjectError> {
        let mut decoder = CanonicalDecoder::new(bytes);
        let tag = decoder
            .text()
            .map_err(|_| ObjectError::InvalidManifestKind)?;
        if tag != "fss.object_manifest.v1" {
            return Err(ObjectError::InvalidManifestKind);
        }
        let kind = decoder
            .text()
            .map_err(|_| ObjectError::InvalidManifestKind)?
            .to_owned();
        if kind.is_empty() || kind.len() > MAX_MANIFEST_KIND_BYTES {
            return Err(ObjectError::InvalidManifestKind);
        }
        let child_count = decoder
            .u64()
            .map_err(|_| ObjectError::InvalidManifestKind)?;
        let child_count_usize =
            usize::try_from(child_count).map_err(|_| ObjectError::ManifestChildren {
                count: usize::MAX,
                maximum: MAX_MANIFEST_CHILDREN,
            })?;
        if child_count_usize > MAX_MANIFEST_CHILDREN {
            return Err(ObjectError::ManifestChildren {
                count: child_count_usize,
                maximum: MAX_MANIFEST_CHILDREN,
            });
        }
        // Every canonical digest occupies one algorithm byte and 32 digest bytes. A count
        // within the format ceiling still must fit the supplied input before it allocates.
        if child_count_usize > decoder.remaining() / 33 {
            return Err(ObjectError::Corrupt(ContentDigest::sha256(bytes)));
        }
        let mut children = Vec::with_capacity(child_count_usize);
        for _ in 0..child_count_usize {
            let digest = decoder
                .digest()
                .map_err(|_| ObjectError::Corrupt(ContentDigest::sha256(bytes)))?;
            children.push(digest);
        }
        if !children.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(ObjectError::Corrupt(ContentDigest::sha256(bytes)));
        }
        let has_metadata = decoder
            .bool()
            .map_err(|_| ObjectError::InvalidManifestKind)?;
        let metadata_digest = if has_metadata {
            let meta = decoder
                .digest()
                .map_err(|_| ObjectError::Corrupt(ContentDigest::sha256(bytes)))?;
            if !children.contains(&meta) {
                return Err(ObjectError::Corrupt(ContentDigest::sha256(bytes)));
            }
            Some(meta)
        } else {
            None
        };
        decoder
            .ensure_finished()
            .map_err(|_| ObjectError::InvalidManifestKind)?;

        let manifest = Self {
            kind,
            children,
            metadata_digest,
            root: ContentDigest::sha256(bytes),
        };
        if manifest.computed_root() != manifest.root {
            return Err(ObjectError::Corrupt(manifest.root));
        }
        Ok(manifest)
    }

    /// Semantic manifest family.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Canonically sorted unique direct object roots, including typed metadata when present.
    #[must_use]
    pub fn children(&self) -> &[ContentDigest] {
        &self.children
    }

    /// Optional content identity for the manifest's typed metadata object.
    #[must_use]
    pub const fn metadata_digest(&self) -> Option<ContentDigest> {
        self.metadata_digest
    }

    /// Canonical manifest object/root digest.
    #[must_use]
    pub const fn root(&self) -> ContentDigest {
        self.root
    }

    /// Recomputes the root from canonical bytes.
    #[must_use]
    pub fn computed_root(&self) -> ContentDigest {
        ContentDigest::sha256(&self.canonical_bytes())
    }

    /// Projects this immutable canonical [`ObjectManifest`] into a self-sealed `fss-core`
    /// `SCHEMA-TRANSFER-MANIFEST-001` (`fss.transfer_manifest.v1`) machine contract.
    ///
    /// Fails closed if `child_lengths` is missing any declared child or supplies undeclared child
    /// digests, if any `repair_groups` entry references an undeclared child, or if total byte
    /// accounting overflows `u64`.
    pub fn to_transfer_manifest_v1(
        &self,
        child_lengths: &BTreeMap<ContentDigest, u64>,
        chunking_policy: &str,
        repair_policy: &str,
        encryption_context: &str,
        repair_groups: Option<&BTreeMap<ContentDigest, String>>,
        source_anchor: Option<EvidenceAnchorRecordV1>,
    ) -> Result<TransferManifestV1, TransferManifestError> {
        if child_lengths.len() != self.children.len() {
            return Err(TransferManifestError::RootLastViolation(format!(
                "child_lengths count ({}) != manifest children count ({})",
                child_lengths.len(),
                self.children.len()
            )));
        }
        if let Some(groups) = repair_groups {
            for digest in groups.keys() {
                if !self.children.contains(digest) {
                    return Err(TransferManifestError::MalformedPayload(format!(
                        "repair_groups references undeclared child '{digest}'"
                    )));
                }
            }
        }

        let mut children = Vec::with_capacity(self.children.len());
        let mut total_bytes: u64 = 0;
        for digest in &self.children {
            let Some(&length) = child_lengths.get(digest) else {
                return Err(TransferManifestError::RootLastViolation(format!(
                    "missing byte length for declared child '{digest}'"
                )));
            };
            total_bytes = total_bytes.checked_add(length).ok_or_else(|| {
                TransferManifestError::RootLastViolation(
                    "sum of declared child lengths overflows u64".to_owned(),
                )
            })?;
            let role = if self.metadata_digest == Some(*digest) {
                "metadata".to_owned()
            } else {
                "child".to_owned()
            };
            let repair_group = repair_groups.and_then(|g| g.get(digest).cloned());
            children.push(TransferManifestChildV1 {
                id: digest.to_text(),
                length,
                role,
                repair_group,
            });
        }

        let root_id = self.root.to_text();
        let manifest_id = format!("manifest:{}", self.root);
        TransferManifestV1 {
            root_id,
            manifest_id,
            object_class: self.kind.clone(),
            children,
            total_bytes,
            chunking_policy: chunking_policy.to_owned(),
            repair_policy: repair_policy.to_owned(),
            encryption_context: encryption_context.to_owned(),
            source_anchor,
            closure_digest: String::new(),
        }
        .sealed_closure()
    }

    /// Independently verifies that a `TransferManifestV1` matches this canonical [`ObjectManifest`]
    /// across its self-binding `closureDigest`, immutable `rootId`, `objectClass`, exact child
    /// digest closure, and typed `"metadata"` child role.
    pub fn verify_transfer_manifest_v1(
        &self,
        manifest: &TransferManifestV1,
    ) -> Result<(), TransferManifestError> {
        manifest.verify_closure_digest()?;
        if self.computed_root() != self.root {
            return Err(TransferManifestError::CompatibilityViolation(
                "ObjectManifest root does not match recomputed canonical bytes".to_owned(),
            ));
        }
        let expected_root = self.root.to_text();
        if manifest.root_id != expected_root {
            return Err(TransferManifestError::CompatibilityViolation(format!(
                "transfer manifest rootId '{}' != ObjectManifest root '{expected_root}'",
                manifest.root_id
            )));
        }
        if manifest.object_class != self.kind {
            return Err(TransferManifestError::CompatibilityViolation(format!(
                "transfer manifest objectClass '{}' != ObjectManifest kind '{}'",
                manifest.object_class, self.kind
            )));
        }
        if manifest.children.len() != self.children.len() {
            return Err(TransferManifestError::RootLastViolation(format!(
                "transfer manifest child count ({}) != ObjectManifest child count ({})",
                manifest.children.len(),
                self.children.len()
            )));
        }
        let expected_set: BTreeSet<ContentDigest> = self.children.iter().copied().collect();
        let mut observed_set = BTreeSet::new();
        for child in &manifest.children {
            let digest = ContentDigest::parse(&child.id).map_err(|_| {
                TransferManifestError::MalformedPayload(format!(
                    "transfer manifest child id '{}' is not a canonical ContentDigest",
                    child.id
                ))
            })?;
            if !expected_set.contains(&digest) {
                return Err(TransferManifestError::RootLastViolation(format!(
                    "transfer manifest child '{digest}' not declared in ObjectManifest"
                )));
            }
            if !observed_set.insert(digest) {
                return Err(TransferManifestError::MalformedPayload(format!(
                    "duplicate parsed child digest '{digest}'"
                )));
            }
            if self.metadata_digest == Some(digest) && child.role != "metadata" {
                return Err(TransferManifestError::CompatibilityViolation(format!(
                    "metadata child '{digest}' must carry role 'metadata', got '{}'",
                    child.role
                )));
            }
            if self.metadata_digest != Some(digest) && child.role == "metadata" {
                return Err(TransferManifestError::CompatibilityViolation(format!(
                    "non-metadata child '{digest}' cannot carry role 'metadata'"
                )));
            }
        }
        Ok(())
    }
}

impl CanonicalEncode for ObjectManifest {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text("fss.object_manifest.v1");
        encoder.text(&self.kind);
        encoder.u64(self.children.len() as u64);
        for child in &self.children {
            encoder.digest(*child);
        }
        match self.metadata_digest {
            Some(digest) => {
                encoder.bool(true);
                encoder.digest(digest);
            }
            None => encoder.bool(false),
        }
    }
}
