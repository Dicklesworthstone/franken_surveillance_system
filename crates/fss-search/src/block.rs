#![forbid(unsafe_code)]
//! One immutable, self-delimiting posting block per committed batch.
//! The prior watermark binds this block to the ordered prefix, including empty ranges.
use super::{Access, Error, Hit, MAX_DOCS, MAX_FAMILY};
use fss_core::{CanonicalEncode, CanonicalEncoder, ContentDigest, EvidenceDeltaBatch, Plane};

pub(super) struct Doc {
    pub hit: Hit,
    family: String,
}

pub(super) struct Block {
    pub docs: Vec<Doc>,
    pub digest: ContentDigest,
    pub wire: Vec<u8>,
    first: u32,
    postings: Vec<u32>,
}

impl Block {
    pub fn build(
        batch: &EvidenceDeltaBatch,
        first: u32,
        prior: ContentDigest,
        access: Access<'_>,
    ) -> Result<Self, Error> {
        let mut docs = Vec::new();
        for delta in &batch.deltas {
            if delta.plane == Plane::Effect || !access.projection.ids.contains(&delta.object_id) {
                continue;
            }
            if delta.family.is_empty() || delta.family.len() > MAX_FAMILY {
                return Err(Error::Malformed);
            }
            if docs.len() >= 1024 || first + docs.len() as u32 >= MAX_DOCS {
                return Err(Error::Budget);
            }
            docs.push(Doc {
                family: delta.family.clone(),
                hit: Hit {
                    ordinal: first + docs.len() as u32,
                    object: delta.object_id.clone(),
                    revision: delta.new_generation,
                    validity: delta.validity,
                    payload: delta.payload_digest,
                },
            });
        }
        // Flat sorted ordinal column. All offsets are projection-absolute, including
        // revisions later superseded by a different block. No rebase on concatenation.
        let end = first + docs.len() as u32;
        let mut postings: Vec<_> = (first..end).collect();
        postings.sort_unstable_by_key(|&id| (&docs[(id - first) as usize].family, id));
        let mut e = CanonicalEncoder::new();
        e.text("fss.search.block.v1");
        e.digest(prior);
        e.digest(batch.batch_digest);
        e.u32(first);
        e.u32(end);
        for doc in &docs {
            e.text(&doc.family);
            doc.hit.object.encode_canonical(&mut e);
            e.u64(doc.hit.revision);
            doc.hit.validity.encode_canonical(&mut e);
            e.digest(doc.hit.payload);
        }
        for id in &postings {
            e.u32(*id);
        }
        let wire = e.finish_checked().map_err(|_| Error::Budget)?;
        Ok(Self {
            docs,
            first,
            postings,
            digest: ContentDigest::sha256(&wire),
            wire,
        })
    }

    pub fn lookup(&self, family: &str) -> impl Iterator<Item = &Hit> {
        let doc = |id: &u32| &self.docs[(id - self.first) as usize];
        let lo = self
            .postings
            .partition_point(|id| doc(id).family.as_str() < family);
        self.postings[lo..]
            .iter()
            .map(doc)
            .take_while(move |d| d.family == family)
            .map(|d| &d.hit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Projection;
    use fss_core::{BatchId, CaptureInterval, EvidenceDelta, LedgerAnchor, ObjectId, TimestampNs};

    #[test]
    fn filter_before_validation_and_assign_only_visible_ordinals()
    -> Result<(), Box<dyn std::error::Error>> {
        let anchor = LedgerAnchor::genesis("site:test");
        let digest = ContentDigest::sha256(b"fixture");
        let visible = ObjectId::parse("obj:sample")?;
        let projection = Projection::new(&anchor, digest, [visible.clone()].into())?;
        let access = Access {
            projection: &projection,
            check: &|| Ok(()),
        };
        let mut batch = EvidenceDeltaBatch {
            basis_anchor: anchor.clone(),
            new_anchor: anchor,
            batch_id: BatchId::parse("batch:test")?,
            deltas: vec![EvidenceDelta {
                delta_id: "r".to_owned(),
                object_id: visible.clone(),
                prior_generation: None,
                new_generation: 1,
                family: "x".repeat(MAX_FAMILY + 1),
                validity: CaptureInterval::new(TimestampNs(0), TimestampNs(1))?,
                plane: Plane::Effect,
                payload_digest: digest,
                witness_digest: None,
                operation_id: None,
            }],
            children: vec![],
            batch_digest: digest,
        };
        assert!(Block::build(&batch, 17, digest, access)?.docs.is_empty());
        batch.deltas[0].plane = Plane::Cognition;
        assert!(matches!(
            Block::build(&batch, 17, digest, access),
            Err(Error::Malformed)
        ));
        batch.deltas[0].object_id = ObjectId::parse("obj:excluded")?;
        assert!(Block::build(&batch, 17, digest, access)?.docs.is_empty());
        batch.deltas[0].object_id = visible;
        batch.deltas[0].family = "event".to_owned();
        assert!(matches!(
            Block::build(&batch, MAX_DOCS, digest, access),
            Err(Error::Budget)
        ));
        let block = Block::build(&batch, MAX_DOCS - 1, digest, access)?;
        assert_eq!(
            block.lookup("event").next().map(|h| h.ordinal),
            Some(MAX_DOCS - 1)
        );
        assert_eq!(block.lookup("Event").count(), 0);
        Ok(())
    }
}
