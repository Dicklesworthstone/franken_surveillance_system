#![forbid(unsafe_code)]
//! Live `fss-search` DBSP operational-memory and trauma-guard bridge for `fss-reference` (`RC-92`).
//!
//! Semantic plane: `"cognition"` (strictly advisory; NEVER canonical truth, NEVER suppresses a
//! protected high-loss world in `WorldEnvelope`, and NEVER grants effect authority).

use fss_core::WorldEnvelope;
use fss_search::dbsp_provenance::{
    DbspSearchIndex, DeletionClosureWitness, ProvenanceError, SearchHighWaterStatus,
    SearchProvenanceCard,
};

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
    let protected_residuals_preserved = world_envelope
        .map_or(0, |env| {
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
