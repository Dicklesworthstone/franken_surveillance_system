#![forbid(unsafe_code)]
//! Durable root-last checkpoint (`FSSD` v1) and signed delta journal (`FSDL` v1) persistence for
//! [`DbspSearchIndex`] (`RC-92`, `RC-T85`).
//!
//! Semantic plane: `"cognition"` (strictly derived and rebuildable from canonical deployment
//! storage; read-only readers NEVER create directories, truncate files, or mutate disk state).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use fss_core::{ContentDigest, DigestAlgorithm, EventHypothesis};

use super::{
    DbspSearchIndex, IndexedSearchDoc, Monomial, ProvenanceBudget, ProvenanceError,
    ProvenancePolynomial, SearchDeltaBatch, SearchDeltaOp, SearchHighWaterStatus,
};

/// Subdirectory under a deployment root storing derived live DBSP search state.
pub const LIVE_SEARCH_SUBDIR: &str = "state/live_search";
/// Atomic root-last checkpoint file (`FSSD` v1).
pub const LIVE_SEARCH_CHECKPOINT_FILE: &str = "search-checkpoint.fssd";
/// Staging temp file used during atomic checkpoint publication.
pub const LIVE_SEARCH_CHECKPOINT_TMP: &str = "search-checkpoint.fssd.tmp";
/// Append-only framed delta journal (`FSDL` v1) written ahead of checkpoint publication.
pub const LIVE_SEARCH_DELTAS_FILE: &str = "search-deltas.fsdl";
/// Default immutable deterministic lexical+semantic quantized model generation ID.
pub const LIVE_SEARCH_DEFAULT_MODEL_GEN: &str = "fss-search-lexsem-q15-v1";

const CHECKPOINT_MAGIC: [u8; 4] = *b"FSSD";
const CHECKPOINT_VERSION: u16 = 1;
const DELTA_MAGIC: [u8; 4] = *b"FSDL";
const DELTA_VERSION: u16 = 1;
const MAX_CHECKPOINT_BYTES: usize = 32 * 1024 * 1024;
const MAX_DELTA_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_DELTA_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Pure read-only load result from `<root>/state/live_search/`.
#[derive(Clone, Debug)]
pub struct DurableSearchReadReport {
    /// True iff `<root>/state/live_search/` exists on disk.
    pub dir_present: bool,
    /// True iff `search-checkpoint.fssd` exists on disk.
    pub checkpoint_present: bool,
    /// Non-`None` iff the checkpoint file was present but failed magic/version/SHA-256 checks.
    pub checkpoint_corrupt: Option<String>,
    /// High-water sequence recorded inside the verified checkpoint (`0` if absent/corrupt).
    pub checkpoint_high_water: u64,
    /// Number of verified complete `FSDL` delta frames replayed past the checkpoint.
    pub replayed_delta_frames: usize,
    /// Trailing unverified/incomplete bytes observed at the end of `search-deltas.fsdl`
    /// (NEVER truncated on read!).
    pub incomplete_tail_bytes: u64,
    /// Total bytes read from disk during this read-only pass.
    pub bytes_read: u64,
    /// Verified checkpoint SHA-256 digest (or reconstructed state digest after read-only replay).
    pub state_digest: Option<ContentDigest>,
    /// Reconstructed read-only index (when uncorrupted and at least checkpoint or delta exists).
    pub index: Option<DbspSearchIndex>,
}

/// Deterministic lowercase tokenization for redacted event/memory text.
#[must_use]
pub fn tokenize_search_text(text: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for raw in
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == ':' || c == '-' || c == '_'))
    {
        let lowered = raw.trim().to_ascii_lowercase();
        if lowered.len() >= 2 && lowered.len() <= 128 {
            set.insert(lowered.clone());
            // Also index sub-parts separated by `:` or `-` so e.g. `sensor:east` matches `east`.
            for part in lowered.split([':', '-', '_']) {
                if part.len() >= 2 {
                    set.insert(part.to_owned());
                }
            }
        }
    }
    set.into_iter().collect()
}

/// Pure integer 8-dim quantized Q15 semantic projection pinned to `model_generation`.
///
/// Deterministic across architectures (zero floats, zero ambient state); changing
/// `model_generation` rotates the feature projection domain so vectors from different
/// generations never mix.
#[must_use]
pub fn deterministic_embedding_q15(model_generation: &str, tokens: &[String]) -> Vec<i16> {
    let mut accum = [0i64; 8];
    for tok in tokens {
        let mut buf = Vec::with_capacity(model_generation.len() + tok.len() + 2);
        buf.extend_from_slice(model_generation.as_bytes());
        buf.push(0x1f);
        buf.extend_from_slice(tok.as_bytes());
        let h = ContentDigest::sha256(&buf);
        let bytes = h.bytes();
        for (i, slot) in accum.iter_mut().enumerate() {
            let b = i64::from(bytes[i]);
            let signed = if (bytes[i + 8] & 1) == 0 {
                b * 64
            } else {
                -(b * 64)
            };
            *slot = slot.saturating_add(signed);
        }
    }
    accum
        .into_iter()
        .map(|v| v.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16)
        .collect()
}

/// Formats a schema-valid `fss.evidence_anchor.v1` `searchGeneration` token
/// (`^[a-z0-9][a-z0-9:+._-]{7,255}$`) encoding model generation, `search_high_water`, and exact
/// freshness status.
#[must_use]
pub fn search_generation_token(model_generation: &str, status: SearchHighWaterStatus) -> String {
    let sanitized: String = model_generation
        .chars()
        .take(64)
        .map(|c| {
            let lc = c.to_ascii_lowercase();
            if lc.is_ascii_lowercase()
                || lc.is_ascii_digit()
                || matches!(lc, ':' | '+' | '.' | '_' | '-')
            {
                lc
            } else {
                '-'
            }
        })
        .collect();
    let gen_part = if sanitized.is_empty() {
        "unknown".to_owned()
    } else {
        sanitized
    };
    let suffix = match status {
        SearchHighWaterStatus::Aligned { anchor_seq } => format!("hw-{anchor_seq}:aligned"),
        SearchHighWaterStatus::Lagging {
            search_high_water,
            authority_anchor,
        } => format!("hw-{search_high_water}:lagging-{authority_anchor}"),
        SearchHighWaterStatus::DegradedNeedsColdRebuild { last_valid_seq } => {
            format!("hw-{last_valid_seq}:degraded")
        }
    };
    let mut full = format!("search:dbsp-v1:{gen_part}:{suffix}");
    if full.len() > 255 {
        full.truncate(255);
    }
    full
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_i64(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_i16(out: &mut Vec<u8>, v: i16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_str(out: &mut Vec<u8>, s: &str) -> Result<(), ProvenanceError> {
    let len = u32::try_from(s.len()).map_err(|_| ProvenanceError::CorruptCheckpoint {
        detail: "string exceeds u32 length".to_owned(),
    })?;
    push_u32(out, len);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ProvenanceError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| ProvenanceError::CorruptCheckpoint {
                detail: "cursor arithmetic overflow".to_owned(),
            })?;
        if end > self.bytes.len() {
            return Err(ProvenanceError::CorruptCheckpoint {
                detail: "unexpected EOF while decoding durable search state".to_owned(),
            });
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ProvenanceError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ProvenanceError> {
        let mut b = [0u8; 2];
        b.copy_from_slice(self.take(2)?);
        Ok(u16::from_be_bytes(b))
    }

    fn u32(&mut self) -> Result<u32, ProvenanceError> {
        let mut b = [0u8; 4];
        b.copy_from_slice(self.take(4)?);
        Ok(u32::from_be_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, ProvenanceError> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(b))
    }

    fn i64(&mut self) -> Result<i64, ProvenanceError> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(i64::from_be_bytes(b))
    }

    fn i16(&mut self) -> Result<i16, ProvenanceError> {
        let mut b = [0u8; 2];
        b.copy_from_slice(self.take(2)?);
        Ok(i16::from_be_bytes(b))
    }

    fn digest(&mut self) -> Result<ContentDigest, ProvenanceError> {
        let mut b = [0u8; 32];
        b.copy_from_slice(self.take(32)?);
        Ok(ContentDigest::new(DigestAlgorithm::Sha256, b))
    }

    fn string(&mut self) -> Result<String, ProvenanceError> {
        let len = usize::try_from(self.u32()?).map_err(|_| ProvenanceError::CorruptCheckpoint {
            detail: "string length overflow".to_owned(),
        })?;
        let slice = self.take(len)?;
        std::str::from_utf8(slice)
            .map(ToOwned::to_owned)
            .map_err(|_| ProvenanceError::CorruptCheckpoint {
                detail: "invalid UTF-8 string in durable search state".to_owned(),
            })
    }
}

fn encode_monomial(out: &mut Vec<u8>, m: &Monomial) -> Result<(), ProvenanceError> {
    let count =
        u32::try_from(m.variables.len()).map_err(|_| ProvenanceError::CorruptCheckpoint {
            detail: "monomial variable count overflow".to_owned(),
        })?;
    push_u32(out, count);
    for v in &m.variables {
        push_str(out, v)?;
    }
    Ok(())
}

fn decode_monomial(cur: &mut Cursor<'_>) -> Result<Monomial, ProvenanceError> {
    let count = usize::try_from(cur.u32()?).map_err(|_| ProvenanceError::CorruptCheckpoint {
        detail: "monomial count overflow".to_owned(),
    })?;
    if count > super::MAX_PROVENANCE_DEGREE {
        return Err(ProvenanceError::CorruptCheckpoint {
            detail: format!("monomial degree {count} exceeds ceiling"),
        });
    }
    let mut vars = Vec::with_capacity(count);
    for _ in 0..count {
        vars.push(cur.string()?);
    }
    Ok(Monomial::from_vars(vars))
}

fn encode_polynomial(out: &mut Vec<u8>, p: &ProvenancePolynomial) -> Result<(), ProvenanceError> {
    let count = u32::try_from(p.terms.len()).map_err(|_| ProvenanceError::CorruptCheckpoint {
        detail: "polynomial term count overflow".to_owned(),
    })?;
    push_u32(out, count);
    for (m, &w) in &p.terms {
        encode_monomial(out, m)?;
        push_i64(out, w);
    }
    Ok(())
}

fn decode_polynomial(cur: &mut Cursor<'_>) -> Result<ProvenancePolynomial, ProvenanceError> {
    let count = usize::try_from(cur.u32()?).map_err(|_| ProvenanceError::CorruptCheckpoint {
        detail: "polynomial count overflow".to_owned(),
    })?;
    if count > super::MAX_PROVENANCE_MONOMIALS {
        return Err(ProvenanceError::CorruptCheckpoint {
            detail: format!("polynomial monomial count {count} exceeds ceiling"),
        });
    }
    let mut terms = BTreeMap::new();
    for _ in 0..count {
        let m = decode_monomial(cur)?;
        let w = cur.i64()?;
        if w != 0 {
            terms.insert(m, w);
        }
    }
    Ok(ProvenancePolynomial { terms })
}

/// Encodes one [`DbspSearchIndex`] into authenticated `FSSD` v1 checkpoint bytes.
pub fn encode_checkpoint(index: &DbspSearchIndex) -> Result<Vec<u8>, ProvenanceError> {
    let mut body = Vec::new();
    body.extend_from_slice(&CHECKPOINT_MAGIC);
    push_u16(&mut body, CHECKPOINT_VERSION);
    push_str(&mut body, &index.model_generation)?;
    push_u64(&mut body, index.search_high_water);
    push_u64(&mut body, index.applied_frame_seq);
    body.extend_from_slice(&index.authority_root.bytes());
    push_u64(&mut body, index.policy_epoch);
    push_u64(&mut body, index.privacy_epoch);
    push_u32(&mut body, index.budget.max_monomials as u32);
    push_u32(&mut body, index.budget.max_degree as u32);
    body.push(u8::from(index.degraded_cold_rebuild_required));

    let doc_count =
        u32::try_from(index.docs.len()).map_err(|_| ProvenanceError::CorruptCheckpoint {
            detail: "doc count overflow".to_owned(),
        })?;
    push_u32(&mut body, doc_count);
    for (doc_id, doc) in &index.docs {
        push_str(&mut body, doc_id)?;
        let tok_count =
            u32::try_from(doc.tokens.len()).map_err(|_| ProvenanceError::CorruptCheckpoint {
                detail: "token count overflow".to_owned(),
            })?;
        push_u32(&mut body, tok_count);
        for tok in &doc.tokens {
            push_str(&mut body, tok)?;
        }
        let emb_len = u32::try_from(doc.embedding_q15.len()).map_err(|_| {
            ProvenanceError::CorruptCheckpoint {
                detail: "embedding length overflow".to_owned(),
            }
        })?;
        push_u32(&mut body, emb_len);
        for &v in &doc.embedding_q15 {
            push_i16(&mut body, v);
        }
        encode_polynomial(&mut body, &doc.provenance)?;
    }

    let trauma_count = u32::try_from(index.trauma_penalties.len()).map_err(|_| {
        ProvenanceError::CorruptCheckpoint {
            detail: "trauma penalty count overflow".to_owned(),
        }
    })?;
    push_u32(&mut body, trauma_count);
    for (key, (bps, poly)) in &index.trauma_penalties {
        push_str(&mut body, key)?;
        push_u16(&mut body, *bps);
        encode_polynomial(&mut body, poly)?;
    }

    let sha = ContentDigest::sha256(&body);
    body.extend_from_slice(&sha.bytes());
    if body.len() > MAX_CHECKPOINT_BYTES {
        return Err(ProvenanceError::CorruptCheckpoint {
            detail: format!("encoded checkpoint exceeds {MAX_CHECKPOINT_BYTES} bytes"),
        });
    }
    Ok(body)
}

fn checkpoint_body(bytes: &[u8]) -> Result<Cursor<'_>, ProvenanceError> {
    if bytes.len() < 4 + 2 + 32 || bytes.len() > MAX_CHECKPOINT_BYTES {
        return Err(ProvenanceError::CorruptCheckpoint {
            detail: format!("invalid FSSD checkpoint length: {} bytes", bytes.len()),
        });
    }
    let (body, trailer) = bytes.split_at(bytes.len() - 32);
    let expected = ContentDigest::sha256(body);
    if expected.bytes().as_slice() != trailer {
        return Err(ProvenanceError::CorruptCheckpoint {
            detail: "FSSD checkpoint SHA-256 verification failed".to_owned(),
        });
    }

    let mut cur = Cursor::new(body);
    if cur.take(4)? != CHECKPOINT_MAGIC {
        return Err(ProvenanceError::CorruptCheckpoint {
            detail: "invalid FSSD checkpoint magic".to_owned(),
        });
    }
    let version = cur.u16()?;
    if version != CHECKPOINT_VERSION {
        return Err(ProvenanceError::CorruptCheckpoint {
            detail: format!("unsupported FSSD checkpoint version {version}"),
        });
    }
    Ok(cur)
}

/// Read only the high water and frame count, without allocating postings. These are
/// candidate replay coordinates. The caller must still compare the entire checkpoint
/// to a canonical reconstruction before certifying it.
pub fn checkpoint_position(bytes: &[u8]) -> Result<(u64, u64), ProvenanceError> {
    let mut cur = checkpoint_body(bytes)?;
    let generation_len = cur.u32()? as usize;
    cur.take(generation_len)?;
    Ok((cur.u64()?, cur.u64()?))
}

/// Decodes and authenticates `FSSD` v1 checkpoint bytes, rebuilding postings deterministically.
pub fn decode_checkpoint(bytes: &[u8]) -> Result<DbspSearchIndex, ProvenanceError> {
    let mut cur = checkpoint_body(bytes)?;
    let model_generation = cur.string()?;
    let search_high_water = cur.u64()?;
    let applied_frame_seq = cur.u64()?;
    let authority_root = cur.digest()?;
    let policy_epoch = cur.u64()?;
    let privacy_epoch = cur.u64()?;
    let max_monomials = cur.u32()? as usize;
    let max_degree = cur.u32()? as usize;
    let budget = ProvenanceBudget::new(max_monomials, max_degree);
    let degraded_flag = cur.u8()?;
    if degraded_flag > 1 {
        return Err(ProvenanceError::CorruptCheckpoint {
            detail: "invalid degraded boolean tag".to_owned(),
        });
    }
    let degraded_cold_rebuild_required = degraded_flag == 1;

    let doc_count = cur.u32()? as usize;
    let mut docs = BTreeMap::new();
    let mut postings: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    for _ in 0..doc_count {
        let doc_id = cur.string()?;
        let tok_count = cur.u32()? as usize;
        let mut tokens = BTreeSet::new();
        for _ in 0..tok_count {
            tokens.insert(cur.string()?);
        }
        let emb_len = cur.u32()? as usize;
        let mut embedding_q15 = Vec::with_capacity(emb_len);
        for _ in 0..emb_len {
            embedding_q15.push(cur.i16()?);
        }
        let provenance = decode_polynomial(&mut cur)?;
        let net = provenance.net_weight();
        if !provenance.is_zero() && net > 0 {
            for tok in &tokens {
                postings
                    .entry(tok.clone())
                    .or_default()
                    .insert(doc_id.clone(), net);
            }
            docs.insert(
                doc_id.clone(),
                IndexedSearchDoc {
                    doc_id,
                    tokens,
                    embedding_q15,
                    provenance,
                },
            );
        }
    }

    let trauma_count = cur.u32()? as usize;
    let mut trauma_penalties = BTreeMap::new();
    for _ in 0..trauma_count {
        let key = cur.string()?;
        let bps = cur.u16()?.min(5_000);
        let poly = decode_polynomial(&mut cur)?;
        if !poly.is_zero() && poly.net_weight() > 0 {
            trauma_penalties.insert(key, (bps, poly));
        }
    }
    if cur.pos != cur.bytes.len() {
        return Err(ProvenanceError::CorruptCheckpoint {
            detail: "trailing unparsed bytes inside FSSD checkpoint body".to_owned(),
        });
    }

    Ok(DbspSearchIndex {
        model_generation,
        search_high_water,
        applied_frame_seq,
        authority_root,
        policy_epoch,
        privacy_epoch,
        budget,
        degraded_cold_rebuild_required,
        docs,
        postings,
        trauma_penalties,
    })
}

/// Encode a single canonical FSDL frame without writing it, for exact replay checks.
pub fn encode_delta_frame(
    frame_seq: u64,
    batch: &SearchDeltaBatch,
    authority_root: ContentDigest,
    policy_epoch: u64,
    privacy_epoch: u64,
) -> Result<Vec<u8>, ProvenanceError> {
    let mut payload = Vec::new();
    push_u64(&mut payload, frame_seq);
    push_u64(&mut payload, batch.anchor_seq);
    payload.extend_from_slice(&authority_root.bytes());
    push_u64(&mut payload, policy_epoch);
    push_u64(&mut payload, privacy_epoch);
    let op_count =
        u32::try_from(batch.ops.len()).map_err(|_| ProvenanceError::CorruptCheckpoint {
            detail: "delta op count overflow".to_owned(),
        })?;
    push_u32(&mut payload, op_count);
    for op in &batch.ops {
        match op {
            SearchDeltaOp::UpsertDocument {
                doc_id,
                tokens,
                embedding_q15,
                model_generation,
                provenance,
                weight,
            } => {
                payload.push(1);
                push_str(&mut payload, doc_id)?;
                push_u32(&mut payload, tokens.len() as u32);
                for t in tokens {
                    push_str(&mut payload, t)?;
                }
                push_u32(&mut payload, embedding_q15.len() as u32);
                for &v in embedding_q15 {
                    push_i16(&mut payload, v);
                }
                push_str(&mut payload, model_generation)?;
                encode_monomial(&mut payload, provenance)?;
                push_i64(&mut payload, *weight);
            }
            SearchDeltaOp::RetractSource { source_var, reason } => {
                payload.push(2);
                push_str(&mut payload, source_var)?;
                push_str(&mut payload, reason)?;
            }
            SearchDeltaOp::RecordTraumaPenalty {
                pattern_key,
                penalty_bps,
                provenance,
            } => {
                payload.push(3);
                push_str(&mut payload, pattern_key)?;
                push_u16(&mut payload, *penalty_bps);
                encode_monomial(&mut payload, provenance)?;
            }
        }
    }
    if payload.len() > MAX_DELTA_FRAME_BYTES {
        return Err(ProvenanceError::CorruptCheckpoint {
            detail: "delta frame exceeds maximum bound".to_owned(),
        });
    }
    let mut frame = Vec::with_capacity(4 + 2 + 4 + payload.len() + 32);
    frame.extend_from_slice(&DELTA_MAGIC);
    push_u16(&mut frame, DELTA_VERSION);
    push_u32(&mut frame, payload.len() as u32);
    frame.extend_from_slice(&payload);
    let sha = ContentDigest::sha256(&frame);
    frame.extend_from_slice(&sha.bytes());
    Ok(frame)
}

#[derive(Clone, Debug)]
struct DecodedDeltaFrame {
    frame_seq: u64,
    batch: SearchDeltaBatch,
    authority_root: ContentDigest,
    policy_epoch: u64,
    privacy_epoch: u64,
}

fn decode_delta_payload(payload: &[u8]) -> Result<DecodedDeltaFrame, ProvenanceError> {
    let mut cur = Cursor::new(payload);
    let frame_seq = cur.u64()?;
    let anchor_seq = cur.u64()?;
    let authority_root = cur.digest()?;
    let policy_epoch = cur.u64()?;
    let privacy_epoch = cur.u64()?;
    let op_count = cur.u32()? as usize;
    let mut ops = Vec::with_capacity(op_count);
    for _ in 0..op_count {
        match cur.u8()? {
            1 => {
                let doc_id = cur.string()?;
                let tok_len = cur.u32()? as usize;
                let mut tokens = Vec::with_capacity(tok_len);
                for _ in 0..tok_len {
                    tokens.push(cur.string()?);
                }
                let emb_len = cur.u32()? as usize;
                let mut embedding_q15 = Vec::with_capacity(emb_len);
                for _ in 0..emb_len {
                    embedding_q15.push(cur.i16()?);
                }
                let model_generation = cur.string()?;
                let provenance = decode_monomial(&mut cur)?;
                let weight = cur.i64()?;
                ops.push(SearchDeltaOp::UpsertDocument {
                    doc_id,
                    tokens,
                    embedding_q15,
                    model_generation,
                    provenance,
                    weight,
                });
            }
            2 => {
                let source_var = cur.string()?;
                let reason = cur.string()?;
                ops.push(SearchDeltaOp::RetractSource { source_var, reason });
            }
            3 => {
                let pattern_key = cur.string()?;
                let penalty_bps = cur.u16()?;
                let provenance = decode_monomial(&mut cur)?;
                ops.push(SearchDeltaOp::RecordTraumaPenalty {
                    pattern_key,
                    penalty_bps,
                    provenance,
                });
            }
            tag => {
                return Err(ProvenanceError::CorruptCheckpoint {
                    detail: format!("unknown FSDL op tag {tag}"),
                });
            }
        }
    }
    if cur.pos != payload.len() {
        return Err(ProvenanceError::CorruptCheckpoint {
            detail: "trailing bytes in FSDL payload".to_owned(),
        });
    }
    Ok(DecodedDeltaFrame {
        frame_seq,
        batch: SearchDeltaBatch { anchor_seq, ops },
        authority_root,
        policy_epoch,
        privacy_epoch,
    })
}

fn sync_dir_best_effort(dir: &Path) -> Result<(), ProvenanceError> {
    let f = File::open(dir).map_err(|e| ProvenanceError::Io {
        detail: format!("open dir for sync: {e}"),
    })?;
    f.sync_all().map_err(|e| ProvenanceError::Io {
        detail: format!("sync dir: {e}"),
    })
}

/// Returns the canonical `<root>/state/live_search` directory path.
#[must_use]
pub fn live_search_dir(deployment_root: &Path) -> PathBuf {
    deployment_root.join(LIVE_SEARCH_SUBDIR)
}

/// Atomically publishes `search-checkpoint.fssd` (write `.tmp` -> `sync_data` -> `rename` -> `sync_dir`).
pub fn save_checkpoint_atomic(
    search_dir: &Path,
    index: &DbspSearchIndex,
) -> Result<ContentDigest, ProvenanceError> {
    fs::create_dir_all(search_dir).map_err(|e| ProvenanceError::Io {
        detail: format!("create live search dir: {e}"),
    })?;
    let bytes = encode_checkpoint(index)?;
    let tmp_path = search_dir.join(LIVE_SEARCH_CHECKPOINT_TMP);
    let final_path = search_dir.join(LIVE_SEARCH_CHECKPOINT_FILE);
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| ProvenanceError::Io {
                detail: format!("create checkpoint tmp: {e}"),
            })?;
        f.write_all(&bytes).map_err(|e| ProvenanceError::Io {
            detail: format!("write checkpoint tmp: {e}"),
        })?;
        f.sync_data().map_err(|e| ProvenanceError::Io {
            detail: format!("sync checkpoint tmp: {e}"),
        })?;
    }
    fs::rename(&tmp_path, &final_path).map_err(|e| ProvenanceError::Io {
        detail: format!("rename checkpoint: {e}"),
    })?;
    sync_dir_best_effort(search_dir)?;
    Ok(index.canonical_state_digest())
}

/// Appends one authenticated `FSDL` v1 delta frame and `sync_data`s it before checkpointing.
pub fn append_delta_frame_synced(
    search_dir: &Path,
    frame_seq: u64,
    batch: &SearchDeltaBatch,
    authority_root: ContentDigest,
    policy_epoch: u64,
    privacy_epoch: u64,
) -> Result<(), ProvenanceError> {
    fs::create_dir_all(search_dir).map_err(|e| ProvenanceError::Io {
        detail: format!("create live search dir: {e}"),
    })?;
    let frame = encode_delta_frame(
        frame_seq,
        batch,
        authority_root,
        policy_epoch,
        privacy_epoch,
    )?;
    let log_path = search_dir.join(LIVE_SEARCH_DELTAS_FILE);
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| ProvenanceError::Io {
            detail: format!("open delta log: {e}"),
        })?;
    f.write_all(&frame).map_err(|e| ProvenanceError::Io {
        detail: format!("append delta frame: {e}"),
    })?;
    f.sync_data().map_err(|e| ProvenanceError::Io {
        detail: format!("sync delta log: {e}"),
    })?;
    Ok(())
}

/// Writer-owner-only cleanup: removes orphaned `.tmp` checkpoint files and truncates an
/// unacknowledged torn tail at the end of `search-deltas.fsdl`.
///
/// MUST ONLY be called by an exclusive deployment writer (`StorageEngine`), never by read-only
/// agents.
pub fn cleanup_owned_artifacts(search_dir: &Path) -> Result<u64, ProvenanceError> {
    if !search_dir.exists() {
        return Ok(0);
    }
    let tmp = search_dir.join(LIVE_SEARCH_CHECKPOINT_TMP);
    if tmp.exists() {
        let _ = fs::remove_file(&tmp);
    }
    let log_path = search_dir.join(LIVE_SEARCH_DELTAS_FILE);
    if !log_path.exists() {
        return Ok(0);
    }
    let bytes = fs::read(&log_path).map_err(|e| ProvenanceError::Io {
        detail: format!("read delta log for owned cleanup: {e}"),
    })?;
    let (_frames, valid_end) = scan_verified_delta_frames(&bytes);
    let truncated = (bytes.len() - valid_end) as u64;
    if truncated > 0 {
        let f = OpenOptions::new()
            .write(true)
            .open(&log_path)
            .map_err(|e| ProvenanceError::Io {
                detail: format!("open delta log for owned truncate: {e}"),
            })?;
        f.set_len(valid_end as u64)
            .map_err(|e| ProvenanceError::Io {
                detail: format!("truncate delta tail: {e}"),
            })?;
        f.sync_data().map_err(|e| ProvenanceError::Io {
            detail: format!("sync truncated delta log: {e}"),
        })?;
        sync_dir_best_effort(search_dir)?;
    }
    Ok(truncated)
}

fn scan_verified_delta_frames(bytes: &[u8]) -> (Vec<DecodedDeltaFrame>, usize) {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 10 <= bytes.len() {
        if bytes[pos..pos + 4] != DELTA_MAGIC {
            break;
        }
        let version = u16::from_be_bytes([bytes[pos + 4], bytes[pos + 5]]);
        if version != DELTA_VERSION {
            break;
        }
        let body_len = u32::from_be_bytes([
            bytes[pos + 6],
            bytes[pos + 7],
            bytes[pos + 8],
            bytes[pos + 9],
        ]) as usize;
        if body_len > MAX_DELTA_FRAME_BYTES {
            break;
        }
        let Some(frame_end) = pos
            .checked_add(10)
            .and_then(|v| v.checked_add(body_len))
            .and_then(|v| v.checked_add(32))
        else {
            break;
        };
        if frame_end > bytes.len() {
            break;
        }
        let signed_slice = &bytes[pos..frame_end - 32];
        let trailer = &bytes[frame_end - 32..frame_end];
        if ContentDigest::sha256(signed_slice).bytes().as_slice() != trailer {
            break;
        }
        match decode_delta_payload(&bytes[pos + 10..pos + 10 + body_len]) {
            Ok(decoded) => {
                out.push(decoded);
                pos = frame_end;
            }
            Err(_) => break,
        }
    }
    (out, pos)
}

/// Strictly read-only loader for `<root>/state/live_search/`.
///
/// NEVER creates directories, deletes `.tmp` files, or truncates `search-deltas.fsdl`.
/// If `search-checkpoint.fssd` is valid, loads it and replays any verified complete `FSDL` delta
/// frames strictly past `checkpoint.search_high_water()` in memory.
pub fn load_durable_read_only(
    search_dir: &Path,
    default_model_generation: &str,
) -> DurableSearchReadReport {
    if !search_dir.exists() {
        return DurableSearchReadReport {
            dir_present: false,
            checkpoint_present: false,
            checkpoint_corrupt: None,
            checkpoint_high_water: 0,
            replayed_delta_frames: 0,
            incomplete_tail_bytes: 0,
            bytes_read: 0,
            state_digest: None,
            index: None,
        };
    }

    let mut bytes_read = 0u64;
    let ckpt_path = search_dir.join(LIVE_SEARCH_CHECKPOINT_FILE);
    let checkpoint_present = ckpt_path.is_file();
    let mut checkpoint_corrupt = None;
    let mut checkpoint_high_water = 0u64;
    let mut base_index: Option<DbspSearchIndex> = None;

    if checkpoint_present {
        match fs::read(&ckpt_path) {
            Ok(raw) => {
                bytes_read = bytes_read.saturating_add(raw.len() as u64);
                match decode_checkpoint(&raw) {
                    Ok(idx) => {
                        checkpoint_high_water = idx.search_high_water();
                        base_index = Some(idx);
                    }
                    Err(err) => {
                        checkpoint_corrupt = Some(format!("{err:?}"));
                    }
                }
            }
            Err(err) => {
                checkpoint_corrupt = Some(format!("checkpoint read error: {err}"));
            }
        }
    }

    // If a checkpoint exists and is corrupt, refuse fail-closed rather than silently bypassing it.
    if checkpoint_corrupt.is_some() {
        return DurableSearchReadReport {
            dir_present: true,
            checkpoint_present,
            checkpoint_corrupt,
            checkpoint_high_water: 0,
            replayed_delta_frames: 0,
            incomplete_tail_bytes: 0,
            bytes_read,
            state_digest: None,
            index: None,
        };
    }

    let mut replayed_delta_frames = 0usize;
    let mut incomplete_tail_bytes = 0u64;
    let log_path = search_dir.join(LIVE_SEARCH_DELTAS_FILE);
    if log_path.is_file()
        && let Ok(meta) = fs::metadata(&log_path)
        && meta.len() <= MAX_DELTA_FILE_BYTES
        && let Ok(mut file) = File::open(&log_path)
    {
        let mut raw = Vec::with_capacity(meta.len() as usize);
        if file.read_to_end(&mut raw).is_ok() {
            bytes_read = bytes_read.saturating_add(raw.len() as u64);
            let (frames, valid_end) = scan_verified_delta_frames(&raw);
            incomplete_tail_bytes = (raw.len() - valid_end) as u64;
            if !frames.is_empty() {
                let inferred_gen = frames.iter().find_map(|f| {
                    f.batch.ops.iter().find_map(|op| match op {
                        SearchDeltaOp::UpsertDocument {
                            model_generation, ..
                        } => Some(model_generation.as_str()),
                        _ => None,
                    })
                });
                let mut idx = base_index.take().unwrap_or_else(|| {
                    DbspSearchIndex::new(inferred_gen.unwrap_or(default_model_generation))
                });
                for frame in frames {
                    if frame.frame_seq > idx.applied_frame_seq() {
                        match idx.apply_batch_strict(
                            &frame.batch,
                            frame.authority_root,
                            frame.policy_epoch,
                            frame.privacy_epoch,
                            false,
                        ) {
                            Ok(()) => {
                                idx.set_applied_frame_seq(frame.frame_seq);
                                replayed_delta_frames += 1;
                            }
                            Err(_) => {
                                // Overflow or generation mismatch marks index degraded cleanly.
                                break;
                            }
                        }
                    }
                }
                base_index = Some(idx);
            }
        }
    }

    let state_digest = base_index
        .as_ref()
        .map(DbspSearchIndex::canonical_state_digest);
    DurableSearchReadReport {
        dir_present: true,
        checkpoint_present,
        checkpoint_corrupt: None,
        checkpoint_high_water,
        replayed_delta_frames,
        incomplete_tail_bytes,
        bytes_read,
        state_digest,
        index: base_index,
    }
}

/// Canonical deterministic Z-set + $\mathbb{Z}[X]$ provenance projection of one committed
/// [`EventHypothesis`] revision (`RC-92`).
///
/// - When `event.revision > 1` (a superseding correction/review of an earlier revision), emits an
///   explicit `RetractSource` on `rev:<event_id>:<prev_rev>` BEFORE inserting the new revision so
///   superseded tokens/states are algebraically retracted (`-1`) instead of lingering as ghosts.
/// - Emits one `+1` `UpsertDocument` monomial per supporting evidence edge (or one event-level
///   monomial if an event has no supporting edges) binding `rev:<event_id>:<rev>`, `sensor:<id>`,
///   `domain:<failure_domain>`, `ev:<digest>`, and `ev:<capsule_digest>` so any subsequent source
///   deletion (`x[ev:<digest>] -> 0`) or sensor privacy rotation (`x[sensor:<id>] -> 0`)
///   deterministically retracts every dependent search row.
#[must_use]
pub fn event_revision_to_search_ops(
    event: &EventHypothesis,
    model_generation: &str,
) -> Vec<SearchDeltaOp> {
    let mut ops = Vec::new();
    let doc_id = event.event_id.as_str().to_owned();
    if event.revision > 1 {
        ops.push(SearchDeltaOp::RetractSource {
            source_var: format!("rev:{doc_id}:{}", event.revision - 1),
            reason: "event_revision_superseded".to_owned(),
        });
    }

    let mut raw_text = format!(
        "event {} rev:{} kind:{} state:{}",
        doc_id,
        event.revision,
        event.kind.as_str(),
        event.state.as_str()
    );
    for z in &event.zone_ids {
        raw_text.push(' ');
        raw_text.push_str(z);
    }
    for t in &event.track_ids {
        raw_text.push(' ');
        raw_text.push_str(t);
    }
    for edge in &event.evidence {
        if !edge.failure_domain.is_empty() {
            raw_text.push(' ');
            raw_text.push_str(&edge.failure_domain);
        }
    }
    if let Some(reason) = &event.uncertainty_reason {
        raw_text.push(' ');
        raw_text.push_str(reason);
    }
    let tokens = tokenize_search_text(&raw_text);
    let embedding_q15 = deterministic_embedding_q15(model_generation, &tokens);

    let rev_var = format!("rev:{doc_id}:{}", event.revision);
    let supporting_edges: Vec<_> = event.evidence.iter().filter(|e| e.supports).collect();
    if supporting_edges.is_empty() {
        ops.push(SearchDeltaOp::UpsertDocument {
            doc_id,
            tokens,
            embedding_q15,
            model_generation: model_generation.to_owned(),
            provenance: Monomial::from_vars(vec![rev_var]),
            weight: 1,
        });
    } else {
        for edge in supporting_edges {
            let mut vars = vec![rev_var.clone(), format!("ev:{}", edge.digest.to_text())];
            if !edge.failure_domain.is_empty() {
                vars.push(format!("domain:{}", edge.failure_domain));
                if edge.failure_domain.starts_with("sensor:") {
                    vars.push(edge.failure_domain.clone());
                }
            }
            if let Some(cap) = edge.capsule_digest {
                vars.push(format!("ev:{}", cap.to_text()));
            }
            ops.push(SearchDeltaOp::UpsertDocument {
                doc_id: doc_id.clone(),
                tokens: tokens.clone(),
                embedding_q15: embedding_q15.clone(),
                model_generation: model_generation.to_owned(),
                provenance: Monomial::from_vars(vars),
                weight: 1,
            });
        }
    }
    ops
}
