#![forbid(unsafe_code)]
//! FSS-170. Certify a negative exact metadata predicate, never a sensor observation.
//! The ordinary search path has no authority to issue this certificate.

use super::{Access, Answer, Error, Generation, Ledger, Query, Visibility};
use fss_core::{
    CanonicalEncoder, Completeness, ContentDigest, CoverageContinuity, CoverageStopReason,
    CoverageWitness, Plane,
};
use fss_object::StagingSpool;

/// Coverage supplied by the authority resolving the grant for this request.
/// Restricted searches remain restricted even if nothing was filtered.
#[derive(Clone, Copy)]
pub enum CoverageInput<'a> {
    /// No approved coverage statement is available.
    Missing,
    /// The requested domain extends beyond the permitted corpus.
    Restricted,
    /// A closed, authorized object set with independent coverage evidence.
    Attested {
        /// Exact metadata-domain statement. Never substitute a camera witness.
        witness: &'a CoverageWitness,
        /// Digest from the approving authority, independent of the presented bytes.
        approved: ContentDigest,
        /// Read capability for the projection's verified local closure.
        spool: &'a StagingSpool,
        /// Separate budget for canonical object lookups, at most 4,096.
        max_keys: u32,
    },
}

/// Why a negative lookup cannot become a certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoverageGap {
    /// Obtain a witness for this exact predicate.
    Missing,
    /// The requested domain is not fully authorized.
    Restricted,
    /// Advance the index and request fresh evidence.
    Lagging,
    /// Publish and verify the local seal.
    Provisional,
    /// The query, authorized domain, generation or anchor is different.
    Mismatch,
    /// Preserve the issuer's independent observation and stop classifications.
    Incomplete {
        /// Whether the observation was continuous.
        continuity: CoverageContinuity,
        /// Whether the whole declared domain was observed.
        completeness: Completeness,
        /// The coverage evaluator's stop reason.
        stop: CoverageStopReason,
        /// Some of the requested scope was explicitly excluded.
        excluded: bool,
        /// The observed set differed from the authorized set.
        domain_mismatch: bool,
    },
}

/// Disposition of the exact lookup at the accompanying answer's watermark.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoverageDecision {
    /// At least one match, including top-k results. No negative claim.
    Matches,
    /// Empty without adequate proof. Preserve unknowns.
    Uncertified(CoverageGap),
    /// No matching eligible latest revision within the named metadata domain.
    Certified(AbsenceCertificate),
}

/// Reproducible commitment to an exhaustive negative metadata lookup.
/// To verify a saved digest, re-run the review under current authority and
/// compare with the newly issued certificate. No physical absence follows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AbsenceCertificate {
    digest: ContentDigest,
    witness: ContentDigest,
    keys_checked: u32,
}

impl AbsenceCertificate {
    /// Binds the complete predicate, seal, witness and canonical scan work.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        self.digest
    }
    /// Handle to the approved coverage statement.
    #[must_use]
    pub fn witness(&self) -> ContentDigest {
        self.witness
    }
    /// Authorized keys examined independently of the posting lists.
    #[must_use]
    pub fn keys_checked(&self) -> u32 {
        self.keys_checked
    }
}

impl Answer {
    /// Predicate for the coverage issuer. Includes the history chain, grant,
    /// analyzer, projection and exact query bounds through the two commitments.
    #[must_use]
    pub fn coverage_predicate(&self) -> String {
        format!(
            "latest-metadata-absent:{}:{}",
            self.watermark.watermark_digest(),
            self.query
        )
    }
}

impl Generation {
    /// Execute the exact query again. A caller-supplied answer cannot establish
    /// absence. Only a complete, current and independently audited scope qualifies.
    pub fn review(
        &self,
        ledger: &Ledger,
        access: Access<'_>,
        query: Query<'_>,
        input: CoverageInput<'_>,
    ) -> Result<(Answer, CoverageDecision), Error> {
        use CoverageDecision::{Certified, Matches, Uncertified};
        let answer = self.search(ledger, access, query)?;
        if !answer.hits.is_empty() {
            return Ok((answer, Matches));
        }
        let (witness, approved, spool, max_keys) = match input {
            CoverageInput::Missing => return Ok((answer, Uncertified(CoverageGap::Missing))),
            CoverageInput::Restricted => return Ok((answer, Uncertified(CoverageGap::Restricted))),
            CoverageInput::Attested {
                witness,
                approved,
                spool,
                max_keys,
            } => (witness, approved, spool, max_keys),
        };
        if !answer.at_head {
            return Ok((answer, Uncertified(CoverageGap::Lagging)));
        }
        let Visibility::Sealed(root) = answer.visibility else {
            return Ok((answer, Uncertified(CoverageGap::Provisional)));
        };
        let cursor = self.water.cursor();
        let ids = &access.projection.ids;
        if max_keys as usize > super::MAX_KEYS || ids.len() > max_keys as usize {
            return Err(Error::Budget);
        }
        if cursor.sequence() == 0
            || witness.anchor != *cursor.last_anchor()
            || witness.negative_predicate != answer.coverage_predicate()
            || witness.authorized_generation != cursor.sequence()
            || witness.observed_generation != cursor.sequence()
            || witness.authorized_domain.len() != ids.len()
            || !witness
                .authorized_domain
                .iter()
                .map(String::as_str)
                .eq(ids.iter().map(|id| id.as_str()))
        {
            return Ok((answer, Uncertified(CoverageGap::Mismatch)));
        }
        // Never hash unbounded or out-of-scope supplied sets. Only the exact
        // validated authorized set can reach the commitment and audit below.
        if witness.observed_domain.len() != ids.len() || !witness.certifies_absence() {
            let gap = CoverageGap::Incomplete {
                continuity: witness.continuity,
                completeness: witness.completeness,
                stop: witness.stop_reason,
                excluded: !witness.excluded_domain.is_empty(),
                domain_mismatch: witness.observed_domain != witness.authorized_domain,
            };
            return Ok((answer, Uncertified(gap)));
        }
        if witness.witness_digest() != approved {
            return Err(Error::Unauthorized);
        }
        self.verify_closure(access, spool, root)?;
        // Independent exact oracle. Walk only named keys, never the entire ledger.
        // This predicate concerns matching revisions, not nonexistence of objects.
        for id in ids {
            access.poll()?;
            if ledger
                .current()
                .objects
                .get(id)
                .is_some_and(|r| r.plane != Plane::Effect && r.family == query.family)
            {
                return Err(Error::Quarantined);
            }
        }
        self.validate(ledger, access)?;
        let keys_checked = ids.len() as u32;
        let mut e = CanonicalEncoder::new();
        e.text("fss.search.metadata_absence.v1");
        e.digest(root);
        e.digest(self.water.watermark_digest());
        e.digest(answer.query);
        e.digest(approved);
        e.u32(keys_checked);
        e.u32(answer.postings);
        let cert = AbsenceCertificate {
            digest: ContentDigest::sha256(&e.finish()),
            witness: approved,
            keys_checked,
        };
        Ok((answer, Certified(cert)))
    }
}
