#![forbid(unsafe_code)]
//! Immutable native custody binding around the shared operator assertion.

use super::*;

const RECORD_DOMAIN: &str = "fss.daemon.native_event_review_record.v1";
const APPROVAL_DOMAIN: &str = "fss.daemon.native_event_review_approval.v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct NativeReviewBasis {
    pub(super) site: String,
    pub(super) root: ContentDigest,
    pub(super) contract: ContentDigest,
    pub(super) manifest: ContentDigest,
    pub(super) principal: String,
    pub(super) head: ProjectionAnchor,
    pub(super) publication_pin: ContentDigest,
    pub(super) effect_pin: ContentDigest,
    pub(super) effect_root: ContentDigest,
    pub(super) effect_length: u64,
}

impl NativeReviewBasis {
    pub(super) fn validate(&self) -> Result<(), ReviewError> {
        for text in [&self.site, &self.principal] {
            if text.is_empty() || text.len() > 256 || text.chars().any(char::is_control) {
                return Err(ReviewError::CustodyMismatch);
            }
        }
        if self.head.commit_sequence == 0 || self.effect_length > MAX_EFFECT_BYTES as u64 {
            return Err(ReviewError::CustodyMismatch);
        }
        for digest in [
            self.root,
            self.contract,
            self.manifest,
            self.head.authority_root,
            self.head.history_root,
            self.head.high_water_digest,
            self.publication_pin,
            self.effect_pin,
            self.effect_root,
        ] {
            if digest.algorithm() != fss_core::DigestAlgorithm::Sha256 || digest.is_laboratory() {
                return Err(ReviewError::CustodyMismatch);
            }
        }
        Ok(())
    }

    pub(super) fn same_custody(&self, original: &Self) -> bool {
        self.site == original.site
            && self.root == original.root
            && self.publication_pin == original.publication_pin
            && self.effect_pin == original.effect_pin
    }

    pub(super) fn same_owner(&self, original: &Self) -> bool {
        self.same_custody(original)
            && self.contract == original.contract
            && self.manifest == original.manifest
            && self.principal == original.principal
    }

    fn encode(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.site);
        encoder.digest(self.root);
        encoder.digest(self.contract);
        encoder.digest(self.manifest);
        encoder.text(&self.principal);
        encoder.u64(self.head.commit_sequence);
        encoder.digest(self.head.authority_root);
        encoder.digest(self.head.history_root);
        encoder.digest(self.head.high_water_digest);
        encoder.digest(self.publication_pin);
        encoder.digest(self.effect_pin);
        encoder.digest(self.effect_root);
        encoder.u64(self.effect_length);
    }

    fn decode(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ReviewError> {
        let basis = Self {
            site: decoder.text()?.to_owned(),
            root: decoder.digest()?,
            contract: decoder.digest()?,
            manifest: decoder.digest()?,
            principal: decoder.text()?.to_owned(),
            head: ProjectionAnchor {
                commit_sequence: decoder.u64()?,
                authority_root: decoder.digest()?,
                history_root: decoder.digest()?,
                high_water_digest: decoder.digest()?,
            },
            publication_pin: decoder.digest()?,
            effect_pin: decoder.digest()?,
            effect_root: decoder.digest()?,
            effect_length: decoder.u64()?,
        };
        basis.validate()?;
        Ok(basis)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct NativeReviewRecord {
    pub(super) basis: NativeReviewBasis,
    pub(super) statement: ReviewRecord,
}

impl NativeReviewRecord {
    pub(super) fn bytes(&self) -> Vec<u8> {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(RECORD_DOMAIN);
        self.basis.encode(&mut encoder);
        encoder.bytes(&self.statement.to_bytes());
        encoder.finish()
    }

    pub(super) fn digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.bytes())
    }

    pub(super) fn decode(bytes: &[u8], digest: ContentDigest) -> Result<Self, ReviewError> {
        if bytes.len() as u64 > MAX_NATIVE_RECORD_BYTES || ContentDigest::sha256(bytes) != digest {
            return Err(ReviewError::CustodyMismatch);
        }
        let mut decoder = CanonicalDecoder::new(bytes);
        if decoder.text()? != RECORD_DOMAIN {
            return Err(ReviewError::CustodyMismatch);
        }
        let basis = NativeReviewBasis::decode(&mut decoder)?;
        let statement_bytes = decoder.bytes()?;
        let statement =
            ReviewRecord::from_bytes(statement_bytes, ContentDigest::sha256(statement_bytes))?;
        decoder.ensure_finished()?;
        let record = Self { basis, statement };
        if record.statement.site() != record.basis.site
            || record.statement.principal() != record.basis.principal
            || record.bytes() != bytes
        {
            return Err(ReviewError::CustodyMismatch);
        }
        Ok(record)
    }

    pub(super) fn approval(&self, review: &ReviewPreview) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(APPROVAL_DOMAIN);
        encoder.digest(self.digest());
        encoder.digest(review.approval());
        ContentDigest::sha256(&encoder.finish())
    }

    pub(super) fn manifest(&self) -> Result<ObjectManifest, ReviewError> {
        let slot = review_slot(self.statement.digest())?;
        Ok(ObjectManifest::new(
            slot.as_str(),
            [self.digest(), self.statement.provenance_manifest()?.root()],
            None,
        )?)
    }
}

pub(super) fn review_slot(statement: ContentDigest) -> Result<SlotName, ReviewError> {
    let text = statement.to_text();
    let hex = text
        .strip_prefix("sha256:")
        .ok_or(ReviewError::CustodyMismatch)?;
    SlotName::parse(&format!("native-event-review-{hex}")).map_err(|_| ReviewError::CustodyMismatch)
}

pub(super) fn review_object(statement: ContentDigest) -> Result<ObjectId, ReviewError> {
    root_reachability_object_id(&review_slot(statement)?).map_err(|_| ReviewError::CustodyMismatch)
}
