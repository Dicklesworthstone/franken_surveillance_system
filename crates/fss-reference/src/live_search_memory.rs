#![forbid(unsafe_code)]
//! Live `fss-search` DBSP operational-memory and trauma-guard bridge for `fss-reference` (`RC-92`).
//!
//! Semantic plane: `"cognition"` (strictly advisory; NEVER canonical truth, NEVER suppresses a
//! protected high-loss world in `WorldEnvelope`, and NEVER grants effect authority).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use fss_core::{ContentDigest, DigestAlgorithm, LedgerAnchor, WorldEnvelope};
use fss_pack::ObjectTombstoneLog;
use fss_search::dbsp_provenance::{
    DbspSearchIndex, DeletionClosureWitness, LIVE_SEARCH_DEFAULT_MODEL_GEN, ProvenanceBudget,
    ProvenanceError, SearchDeltaBatch, SearchDeltaOp, SearchHighWaterStatus, SearchProvenanceCard,
    deterministic_embedding_q15, event_revision_to_search_ops, live_search_dir,
    load_durable_read_only, search_generation_token, tokenize_search_text,
};

use crate::agent_orient::{OrientLimits, read_deployment};

/// Advisory search + trauma-guard projection attached to an agent orientation / investigation view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdvisorySearchContext {
    /// Exact alignment between `search_high_water` and `authority_anchor`.
    pub high_water_status: SearchHighWaterStatus,
    /// Ranked advisory document hits `(doc_id, score_bps)`.
    pub hits: Vec<(String, i64)>,
    /// Galaxy-Brain $\mathbb{Z}[X]$ provenance cards for returned hits.
    pub provenance_cards: Vec<SearchProvenanceCard>,
    /// Count of protected high-loss adversarial residuals verified UNMODIFIED in `WorldEnvelope`.
    pub protected_residuals_preserved: usize,
    /// Strictly `false`: advisory memory/search NEVER grants effect authority.
    pub grants_effect_authority: bool,
}

/// Evaluates live `fss-search` context and trauma-guard penalties for agent orientation/investigation
/// while proving non-interference with `WorldEnvelope`'s protected high-loss residuals.
#[must_use]
pub fn build_advisory_search_context(
    index: &DbspSearchIndex,
    authority_anchor: u64,
    query_tokens: &[&str],
    query_embedding_q15: &[i16],
    pattern_key: Option<&str>,
    world_envelope: Option<&WorldEnvelope>,
) -> AdvisorySearchContext {
    let high_water_status = index.high_water_status(authority_anchor);
    let hits = index.query_hybrid(query_tokens, query_embedding_q15, pattern_key);
    let provenance_cards: Vec<SearchProvenanceCard> = hits
        .iter()
        .filter_map(|(doc_id, _)| index.explain_doc(doc_id, pattern_key))
        .collect();
    let protected_residuals_preserved = world_envelope.map_or(0, |env| {
        env.adversarial_residuals
            .iter()
            .filter(|w| w.protected)
            .count()
    });
    AdvisorySearchContext {
        high_water_status,
        hits,
        provenance_cards,
        protected_residuals_preserved,
        grants_effect_authority: false,
    }
}

/// Enforces the Cross-Plane Retraction Invariant inside `fss-reference` deletion workflows:
/// deletion closure cannot certify completion until `fss-search` confirms 0 surviving references
/// at or past `deletion_anchor_seq`.
pub fn verify_search_deletion_closure(
    index: &DbspSearchIndex,
    retracted_source: &str,
    deletion_anchor_seq: u64,
) -> Result<DeletionClosureWitness, ProvenanceError> {
    index.certify_deletion_closure(retracted_source, deletion_anchor_seq)
}

/// Freshness and integrity classification of `<root>/state/live_search/` relative to a canonical
/// [`LedgerAnchor`] (`RC-92`, `RC-T85`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LiveSearchFreshness {
    /// Deployment has never created `<root>/state/live_search/`.
    Absent,
    /// `search_high_water >= authority_anchor`, uncorrupted, model generation and privacy epoch match.
    Aligned,
    /// `search_high_water < authority_anchor` (explicit lag — NEVER silent partial truth!).
    Lagging,
    /// Provenance polynomial budget overflowed or index flagged itself needing cold rebuild.
    DegradedColdRebuildRequired,
    /// Index model generation differs from caller's expected embedding generation.
    ModelGenerationMismatch {
        /// Expected model generation.
        expected: String,
        /// Observed persisted generation.
        observed: String,
    },
    /// Index privacy epoch lags behind the deployment anchor's privacy epoch.
    PrivacyEpochStale {
        /// Anchor privacy epoch.
        expected: u64,
        /// Persisted search checkpoint privacy epoch.
        observed: u64,
    },
    /// Persisted checkpoint failed structural or SHA-256 verification.
    CorruptCheckpoint {
        /// Secret-free diagnostic detail.
        detail: String,
    },
}

impl LiveSearchFreshness {
    /// Stable lowercase freshness status string for machine outputs.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Aligned => "aligned",
            Self::Lagging => "lagging",
            Self::DegradedColdRebuildRequired => "degraded_cold_rebuild_required",
            Self::ModelGenerationMismatch { .. } => "model_generation_mismatch",
            Self::PrivacyEpochStale { .. } => "privacy_epoch_stale",
            Self::CorruptCheckpoint { .. } => "corrupt_checkpoint",
        }
    }
}

/// Pure read-only inspection of persisted live DBSP search state against a canonical [`LedgerAnchor`].
#[derive(Clone, Debug)]
pub struct LiveSearchInspection {
    /// Exact freshness and health classification.
    pub freshness: LiveSearchFreshness,
    /// Persisted model generation (if decoded).
    pub model_generation: Option<String>,
    /// Effective search high-water sequence (after read-only delta replay).
    pub search_high_water: u64,
    /// Authoritative ledger commit sequence compared against.
    pub authority_anchor: u64,
    /// High-water sequence persisted inside `search-checkpoint.fssd`.
    pub checkpoint_high_water: u64,
    /// Number of verified `FSDL` delta frames replayed read-only past the checkpoint.
    pub replayed_delta_frames: usize,
    /// Trailing unverified bytes observed in `search-deltas.fsdl` (never truncated on read).
    pub incomplete_tail_bytes: u64,
    /// Total disk bytes read during this read-only inspection pass.
    pub bytes_read: u64,
    /// Schema-valid `fss.evidence_anchor.v1` `searchGeneration` token (when live search exists).
    pub search_generation_token: Option<String>,
    /// Canonical SHA-256 state digest of the verified index (when uncorrupted).
    pub state_digest: Option<ContentDigest>,
    /// Explicit degradation notice surfaced in agent envelopes whenever not cleanly aligned.
    pub degradation_notice: Option<String>,
    /// Explicit warning surfaced on lag, corruption, generation mismatch, or privacy drift.
    pub warning_notice: Option<String>,
    /// Verified read-only index (available when not corrupt/absent).
    pub index: Option<DbspSearchIndex>,
}

impl LiveSearchInspection {
    /// Returns a `proofPointers` token referencing the verified DBSP checkpoint state digest.
    #[must_use]
    pub fn proof_pointer(&self) -> Option<String> {
        self.state_digest
            .map(|d| format!("search:dbsp:{}", d.to_text()))
    }

    /// Returns the non-negative anchor lag (`authority_anchor.saturating_sub(search_high_water)`).
    #[must_use]
    pub const fn lag(&self) -> u64 {
        self.authority_anchor.saturating_sub(self.search_high_water)
    }
}

/// Inspects `<deployment_root>/state/live_search/` strictly read-only against `anchor` (`RC-92`).
///
/// Guarantees zero filesystem writes, zero directory creation, and zero file truncation.
#[must_use]
pub fn inspect_live_search_read_only(
    deployment_root: &Path,
    anchor: &LedgerAnchor,
    expected_model_generation: Option<&str>,
) -> LiveSearchInspection {
    let dir = live_search_dir(deployment_root);
    let report = load_durable_read_only(&dir, LIVE_SEARCH_DEFAULT_MODEL_GEN);
    let authority_anchor = anchor.commit_sequence;

    if !report.dir_present {
        return LiveSearchInspection {
            freshness: LiveSearchFreshness::Absent,
            model_generation: None,
            search_high_water: 0,
            authority_anchor,
            checkpoint_high_water: 0,
            replayed_delta_frames: 0,
            incomplete_tail_bytes: 0,
            bytes_read: 0,
            search_generation_token: None,
            state_digest: None,
            degradation_notice: None,
            warning_notice: None,
            index: None,
        };
    }

    if let Some(detail) = report.checkpoint_corrupt {
        let token = search_generation_token(
            "corrupt",
            SearchHighWaterStatus::DegradedNeedsColdRebuild { last_valid_seq: 0 },
        );
        return LiveSearchInspection {
            freshness: LiveSearchFreshness::CorruptCheckpoint {
                detail: detail.clone(),
            },
            model_generation: None,
            search_high_water: 0,
            authority_anchor,
            checkpoint_high_water: 0,
            replayed_delta_frames: 0,
            incomplete_tail_bytes: 0,
            bytes_read: report.bytes_read,
            search_generation_token: Some(token),
            state_digest: None,
            degradation_notice: Some(format!(
                "Live search checkpoint is corrupt ({detail}); read-only views refuse unverified search state until daemon cold rebuild completes."
            )),
            warning_notice: Some(format!(
                "Live DBSP search checkpoint corrupt at authority anchor {authority_anchor}; search_high_water=0 (degraded)."
            )),
            index: None,
        };
    }

    let Some(index) = report.index else {
        let token = search_generation_token(
            LIVE_SEARCH_DEFAULT_MODEL_GEN,
            SearchHighWaterStatus::Lagging {
                search_high_water: 0,
                authority_anchor,
            },
        );
        return LiveSearchInspection {
            freshness: if authority_anchor == 0 {
                LiveSearchFreshness::Aligned
            } else {
                LiveSearchFreshness::Lagging
            },
            model_generation: Some(LIVE_SEARCH_DEFAULT_MODEL_GEN.to_owned()),
            search_high_water: 0,
            authority_anchor,
            checkpoint_high_water: 0,
            replayed_delta_frames: 0,
            incomplete_tail_bytes: report.incomplete_tail_bytes,
            bytes_read: report.bytes_read,
            search_generation_token: Some(token),
            state_digest: None,
            degradation_notice: (authority_anchor > 0).then(|| {
                format!(
                    "Live search directory exists with no verified checkpoint or deltas yet (search_high_water=0 < authority_anchor={authority_anchor})."
                )
            }),
            warning_notice: (authority_anchor > 0).then(|| {
                format!(
                    "Live search lags behind authority anchor ({} < {}).",
                    0, authority_anchor
                )
            }),
            index: None,
        };
    };

    let hw = index.search_high_water();
    let model_gen = index.model_generation().to_owned();
    let mut degradation_parts = Vec::new();
    let mut warning_notice = None;

    let freshness = if index.is_degraded() {
        degradation_parts.push(format!(
            "Live search provenance budget overflowed at search_high_water={hw} (degraded; cold rebuild required before deletion certification)."
        ));
        warning_notice = Some(format!(
            "Live search degraded at high_water={hw} (provenance budget exceeded; cold rebuild required)."
        ));
        LiveSearchFreshness::DegradedColdRebuildRequired
    } else if let Some(expected_gen) = expected_model_generation
        && expected_gen != model_gen
    {
        degradation_parts.push(format!(
            "Live search model generation mismatch (expected `{expected_gen}`, observed `{model_gen}`); refusing cross-generation score blending."
        ));
        warning_notice = Some(format!(
            "Live search model generation mismatch: expected `{expected_gen}`, observed `{model_gen}`."
        ));
        LiveSearchFreshness::ModelGenerationMismatch {
            expected: expected_gen.to_owned(),
            observed: model_gen.clone(),
        }
    } else if index.privacy_epoch() < anchor.privacy_epoch {
        degradation_parts.push(format!(
            "Live search privacy epoch {} lags behind anchor privacy epoch {}; withholding unverified hits until retraction completes.",
            index.privacy_epoch(),
            anchor.privacy_epoch
        ));
        warning_notice = Some(format!(
            "Live search privacy epoch stale ({} < {}).",
            index.privacy_epoch(),
            anchor.privacy_epoch
        ));
        LiveSearchFreshness::PrivacyEpochStale {
            expected: anchor.privacy_epoch,
            observed: index.privacy_epoch(),
        }
    } else if hw < authority_anchor {
        degradation_parts.push(format!(
            "Live search lags authority anchor (search_high_water={hw} < authority_anchor={authority_anchor}); search results are strictly advisory and incomplete for commits {}..={authority_anchor}.",
            hw + 1
        ));
        warning_notice = Some(format!(
            "Live search high_water={hw} lags authority_anchor={authority_anchor}."
        ));
        LiveSearchFreshness::Lagging
    } else {
        LiveSearchFreshness::Aligned
    };

    if report.incomplete_tail_bytes > 0 {
        degradation_parts.push(format!(
            "Live search delta log ends with {} unacknowledged trailing bytes (left untouched by read-only inspection).",
            report.incomplete_tail_bytes
        ));
    }
    if report.replayed_delta_frames > 0 && report.checkpoint_high_water < hw {
        degradation_parts.push(format!(
            "Live search replayed {} verified delta frame(s) read-only past checkpoint high_water={} to reach search_high_water={hw}.",
            report.replayed_delta_frames, report.checkpoint_high_water
        ));
    }

    let hw_status = match &freshness {
        LiveSearchFreshness::Aligned => SearchHighWaterStatus::Aligned { anchor_seq: hw },
        LiveSearchFreshness::Lagging => SearchHighWaterStatus::Lagging {
            search_high_water: hw,
            authority_anchor,
        },
        _ => SearchHighWaterStatus::DegradedNeedsColdRebuild { last_valid_seq: hw },
    };
    let token = search_generation_token(&model_gen, hw_status);
    let degradation_notice = (!degradation_parts.is_empty()).then(|| degradation_parts.join(" "));

    LiveSearchInspection {
        freshness,
        model_generation: Some(model_gen),
        search_high_water: hw,
        authority_anchor,
        checkpoint_high_water: report.checkpoint_high_water,
        replayed_delta_frames: report.replayed_delta_frames,
        incomplete_tail_bytes: report.incomplete_tail_bytes,
        bytes_read: report.bytes_read,
        search_generation_token: Some(token),
        state_digest: report.state_digest,
        degradation_notice,
        warning_notice,
        index: Some(index),
    }
}

/// Independent cold fold directly from canonical persisted deployment storage (`<root>/ledger`,
/// `<root>/objects/packs`, and `<root>/objects/roots/object-tombstones.fssr`) WITHOUT reading
/// `<root>/state/live_search/` (`RC-T85`).
///
/// Used as an independent cold oracle after the daemon producer process has exited or been killed.
pub fn independent_cold_fold_from_deployment(
    deployment_root: &Path,
    model_generation: &str,
    extra_retracted_sources: &[String],
) -> Result<DbspSearchIndex, String> {
    let snapshot = read_deployment(deployment_root, &OrientLimits::default())
        .map_err(|e| format!("cold read_deployment failed: {e}"))?;

    // Collect every committed (revision, event) ordered canonically across lineages.
    let mut index = DbspSearchIndex::with_budget(model_generation, ProvenanceBudget::default());
    let mut ordered: Vec<(u64, String, u64, fss_core::EventHypothesis)> = Vec::new();
    for retained in &snapshot.events {
        let rev_count = retained.revisions.len();
        for (i, rev) in retained.revisions.iter().enumerate() {
            // Preserve exact revision order within each lineage and place latest revision at its
            // committed sequence.
            let seq_hint = if i + 1 == rev_count {
                retained.committed_sequence
            } else {
                retained
                    .committed_sequence
                    .saturating_sub((rev_count - 1 - i) as u64)
                    .max(1)
            };
            ordered.push((
                seq_hint,
                rev.event_id.as_str().to_owned(),
                rev.revision,
                rev.clone(),
            ));
        }
    }
    ordered.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    for (seq, _id, _rev, event) in ordered {
        let ops = event_revision_to_search_ops(&event, model_generation);
        let batch = SearchDeltaBatch {
            anchor_seq: seq,
            ops,
        };
        index
            .apply_batch(&batch)
            .map_err(|e| format!("cold fold apply_batch failed: {e:?}"))?;
    }

    // Apply all persisted pack deletion tombstones read-only so deleted evidence never resurrects!
    let mut retracted_vars: BTreeSet<String> = extra_retracted_sources.iter().cloned().collect();
    let tombstone_path = deployment_root.join("objects/roots/object-tombstones.fssr");
    if tombstone_path.is_file() {
        let raw = fs::read(&tombstone_path)
            .map_err(|e| format!("cold read object-tombstones.fssr failed: {e}"))?;
        let entries = ObjectTombstoneLog::decode_readonly(&raw)
            .map_err(|e| format!("cold decode object-tombstones.fssr failed: {e}"))?;
        for digest_bytes in entries.keys() {
            let d = ContentDigest::new(DigestAlgorithm::Sha256, *digest_bytes);
            retracted_vars.insert(format!("ev:{}", d.to_text()));
        }
    }
    if !retracted_vars.is_empty() {
        let retract_ops: Vec<SearchDeltaOp> = retracted_vars
            .into_iter()
            .map(|source_var| SearchDeltaOp::RetractSource {
                source_var,
                reason: "deletion_tombstone".to_owned(),
            })
            .collect();
        let batch = SearchDeltaBatch {
            anchor_seq: snapshot
                .anchor
                .commit_sequence
                .max(index.search_high_water()),
            ops: retract_ops,
        };
        index
            .apply_batch(&batch)
            .map_err(|e| format!("cold fold tombstone retraction failed: {e:?}"))?;
    }

    index.bind_anchor_metadata(
        snapshot.anchor.commit_sequence,
        snapshot.anchor.state_root,
        snapshot.anchor.policy_epoch,
        snapshot.anchor.privacy_epoch,
    );
    Ok(index)
}

/// One authorized advisory search hit returned from the persisted live DBSP index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveSearchAdvisoryHit {
    /// Document / event ID.
    pub doc_id: String,
    /// Hybrid lexical+semantic score in basis points (after capped advisory trauma penalty).
    pub score_bps: i64,
    /// Exact $\mathbb{Z}$-set net multiplicity ($\sum w_i > 0$).
    pub multiplicity: i64,
    /// Galaxy-Brain $\mathbb{Z}[X]$ provenance card (`provenance_class == "advisory"`,
    /// `grants_effect_authority == false`).
    pub provenance_card: SearchProvenanceCard,
}

/// Bounded read-only advisory search outcome at a common canonical anchor (`RC-92`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveSearchQueryOutcome {
    /// Freshness classification relative to `authority_anchor`.
    pub freshness: LiveSearchFreshness,
    /// Search high-water sequence.
    pub search_high_water: u64,
    /// Canonical authority anchor sequence.
    pub authority_anchor: u64,
    /// Schema-valid `searchGeneration` token (if live search exists).
    pub search_generation: Option<String>,
    /// Verified checkpoint/state digest pointer.
    pub proof_pointer: Option<String>,
    /// Ranked authorized hits (bounded by `top_k`).
    pub hits: Vec<LiveSearchAdvisoryHit>,
    /// Number of authorized hits omitted because of `top_k` truncation.
    pub omitted_hits: usize,
    /// Continuation cursor if more hits remain (`None` when complete).
    pub continuation: Option<String>,
    /// Disk bytes read to answer this query.
    pub bytes_read: u64,
    /// Strictly `false`: advisory search NEVER grants effect authority.
    pub grants_effect_authority: bool,
    /// Explicit degradation notice, if any.
    pub degradation_notice: Option<String>,
}

/// Executes a bounded read-only advisory query over persisted live DBSP search state (`RC-92`).
///
/// Refuses returning hits (returns empty hits + explicit degradation) if the index is corrupt,
/// model-mismatched, privacy-stale, or degraded — NEVER returning unverified or retracted hits!
#[must_use]
pub fn query_live_search_advisory(
    inspection: &LiveSearchInspection,
    query: &str,
    pattern_key: Option<&str>,
    top_k: usize,
) -> LiveSearchQueryOutcome {
    let top_k = top_k.clamp(1, 100);
    let readable = matches!(
        inspection.freshness,
        LiveSearchFreshness::Aligned | LiveSearchFreshness::Lagging
    );
    let Some(index) = inspection.index.as_ref().filter(|_| readable) else {
        return LiveSearchQueryOutcome {
            freshness: inspection.freshness.clone(),
            search_high_water: inspection.search_high_water,
            authority_anchor: inspection.authority_anchor,
            search_generation: inspection.search_generation_token.clone(),
            proof_pointer: inspection.proof_pointer(),
            hits: Vec::new(),
            omitted_hits: 0,
            continuation: None,
            bytes_read: inspection.bytes_read,
            grants_effect_authority: false,
            degradation_notice: inspection.degradation_notice.clone(),
        };
    };

    let q_tokens_owned = tokenize_search_text(query);
    if q_tokens_owned.is_empty() {
        return LiveSearchQueryOutcome {
            freshness: inspection.freshness.clone(),
            search_high_water: inspection.search_high_water,
            authority_anchor: inspection.authority_anchor,
            search_generation: inspection.search_generation_token.clone(),
            proof_pointer: inspection.proof_pointer(),
            hits: Vec::new(),
            omitted_hits: 0,
            continuation: None,
            bytes_read: inspection.bytes_read,
            grants_effect_authority: false,
            degradation_notice: inspection.degradation_notice.clone(),
        };
    }
    let q_tokens: Vec<&str> = q_tokens_owned.iter().map(String::as_str).collect();
    let q_emb = deterministic_embedding_q15(index.model_generation(), &q_tokens_owned);
    // Require at least one matching lexical token when ranking text queries with hash-projected
    // Q15 embeddings so disjoint vocabularies (such as deleted canary queries) never false-match
    // unrelated surviving documents via random 8-dim sign collisions.
    let all_ranked: Vec<(String, i64)> = index
        .query_hybrid(&q_tokens, &q_emb, pattern_key)
        .into_iter()
        .filter(|(doc_id, _)| {
            index
                .docs()
                .get(doc_id)
                .is_some_and(|doc| q_tokens.iter().any(|tok| doc.tokens.contains(*tok)))
        })
        .collect();
    let total = all_ranked.len();
    let omitted_hits = total.saturating_sub(top_k);
    let continuation = (omitted_hits > 0).then(|| {
        format!(
            "search:cursor:hw={}:offset={top_k}:total={total}",
            inspection.search_high_water
        )
    });

    let hits: Vec<LiveSearchAdvisoryHit> = all_ranked
        .into_iter()
        .take(top_k)
        .filter_map(|(doc_id, score_bps)| {
            let doc = index.docs().get(&doc_id)?;
            let card = index.explain_doc(&doc_id, pattern_key)?;
            Some(LiveSearchAdvisoryHit {
                doc_id,
                score_bps,
                multiplicity: doc.provenance.net_weight(),
                provenance_card: card,
            })
        })
        .collect();

    LiveSearchQueryOutcome {
        freshness: inspection.freshness.clone(),
        search_high_water: inspection.search_high_water,
        authority_anchor: inspection.authority_anchor,
        search_generation: inspection.search_generation_token.clone(),
        proof_pointer: inspection.proof_pointer(),
        hits,
        omitted_hits,
        continuation,
        bytes_read: inspection.bytes_read,
        grants_effect_authority: false,
        degradation_notice: inspection.degradation_notice.clone(),
    }
}
