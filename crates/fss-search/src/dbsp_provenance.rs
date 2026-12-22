#![forbid(unsafe_code)]
//! DBSP $\mathcal{Z}$-set incremental search index with $\mathbb{Z}[X]$ provenance semiring
//! polynomials, cross-plane deletion retraction closure, and advisory-only trauma guard
//! (`RC-92`, `RC-T85`, Alien Graveyard §6.1 DBSP + §8.9 Provenance Semirings).
//!
//! Semantic plane: `"cognition"` (strictly derived, never canonical truth, never grants effect
//! authority, never suppresses protected high-loss worlds).

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm};

pub mod durable;
pub use durable::{
    DurableSearchReadReport, LIVE_SEARCH_CHECKPOINT_FILE, LIVE_SEARCH_CHECKPOINT_TMP,
    LIVE_SEARCH_DEFAULT_MODEL_GEN, LIVE_SEARCH_DELTAS_FILE, LIVE_SEARCH_SUBDIR,
    append_delta_frame_synced, cleanup_owned_artifacts, deterministic_embedding_q15,
    event_revision_to_search_ops, live_search_dir, load_durable_read_only, save_checkpoint_atomic,
    search_generation_token, tokenize_search_text,
};

/// Hard ceiling on monomials per provenance polynomial before cold-rebuild fallback.
pub const MAX_PROVENANCE_MONOMIALS: usize = 64;
/// Hard ceiling on monomial degree (distinct source indeterminates multiplied together).
pub const MAX_PROVENANCE_DEGREE: usize = 16;

/// Configurable provenance expansion bounds for [`DbspSearchIndex`] (`RC-92`, `RC-T85`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProvenanceBudget {
    /// Maximum distinct monomials per polynomial (`1..=MAX_PROVENANCE_MONOMIALS`).
    pub max_monomials: usize,
    /// Maximum distinct variables per monomial (`1..=MAX_PROVENANCE_DEGREE`).
    pub max_degree: usize,
}

impl Default for ProvenanceBudget {
    fn default() -> Self {
        Self {
            max_monomials: MAX_PROVENANCE_MONOMIALS,
            max_degree: MAX_PROVENANCE_DEGREE,
        }
    }
}

impl ProvenanceBudget {
    /// Constructs a validated provenance budget clamped strictly inside constitutional ceilings.
    #[must_use]
    pub const fn new(max_monomials: usize, max_degree: usize) -> Self {
        let clamped_monomials = if max_monomials == 0 {
            1
        } else if max_monomials > MAX_PROVENANCE_MONOMIALS {
            MAX_PROVENANCE_MONOMIALS
        } else {
            max_monomials
        };
        let clamped_degree = if max_degree == 0 {
            1
        } else if max_degree > MAX_PROVENANCE_DEGREE {
            MAX_PROVENANCE_DEGREE
        } else {
            max_degree
        };
        Self {
            max_monomials: clamped_monomials,
            max_degree: clamped_degree,
        }
    }
}

/// One sorted, duplicate-free product of source indeterminates $\prod_{e \in D} x_e$.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Monomial {
    /// Sorted canonical source identifiers (e.g., `"cam:north:seq:12"`, `"poe:switch-1"`).
    pub variables: Vec<String>,
}

impl Monomial {
    /// Multiplicative identity $1$ (empty product).
    #[must_use]
    pub const fn one() -> Self {
        Self {
            variables: Vec::new(),
        }
    }

    /// Single variable $x_v$.
    #[must_use]
    pub fn var(name: impl Into<String>) -> Self {
        Self {
            variables: vec![name.into()],
        }
    }

    /// Constructs a canonical sorted monomial from an iterator of variable names.
    #[must_use]
    pub fn from_vars(vars: impl IntoIterator<Item = String>) -> Self {
        let set: BTreeSet<String> = vars.into_iter().collect();
        Self {
            variables: set.into_iter().collect(),
        }
    }

    /// Degree of this monomial (number of distinct source variables).
    #[must_use]
    pub fn degree(&self) -> usize {
        self.variables.len()
    }

    /// Multiplies two monomials in the idempotent-variable provenance algebra ($x \cdot x = x$).
    pub fn mul_checked(&self, other: &Self) -> Result<Self, ProvenanceError> {
        let mut merged: BTreeSet<String> = self.variables.iter().cloned().collect();
        for v in &other.variables {
            merged.insert(v.clone());
        }
        if merged.len() > MAX_PROVENANCE_DEGREE {
            return Err(ProvenanceError::DegreeOverflow {
                degree: merged.len(),
                max_degree: MAX_PROVENANCE_DEGREE,
            });
        }
        Ok(Self {
            variables: merged.into_iter().collect(),
        })
    }

    /// Formats this monomial as a readable algebraic product (e.g. `x[cam:1]*x[poe:a]`).
    #[must_use]
    pub fn format_expr(&self) -> String {
        if self.variables.is_empty() {
            "1".to_owned()
        } else {
            self.variables
                .iter()
                .map(|v| format!("x[{v}]"))
                .collect::<Vec<_>>()
                .join("*")
        }
    }
}

/// Typed error from bounded $\mathbb{Z}[X]$ provenance polynomial arithmetic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProvenanceError {
    /// Monomial count exceeded [`MAX_PROVENANCE_MONOMIALS`] -> degrade to cold ledger recomputation.
    MonomialOverflow {
        /// Observed monomial count.
        count: usize,
        /// Configured hard ceiling.
        max_monomials: usize,
    },
    /// Monomial degree exceeded [`MAX_PROVENANCE_DEGREE`] -> degrade to cold ledger recomputation.
    DegreeOverflow {
        /// Observed degree.
        degree: usize,
        /// Configured hard ceiling.
        max_degree: usize,
    },
    /// Embedding model generation mismatch — never blend vectors across generations.
    ModelGenerationMismatch {
        /// Index pinned generation.
        expected: String,
        /// Incoming delta generation.
        observed: String,
    },
    /// Deletion closure refused because retracted digests still survive or high-water lags.
    DeletionClosureRefused {
        /// Secret-free diagnostic reason.
        reason: String,
    },
    /// Batch sequence violated monotonic / contiguous high-water ordering (`RC-92`).
    SkippedBatch {
        /// Next sequence expected by the projector.
        expected_next_seq: u64,
        /// Observed batch anchor sequence.
        observed_seq: u64,
    },
    /// Persisted checkpoint or delta frame failed structural or SHA-256 verification.
    CorruptCheckpoint {
        /// Secret-free diagnostic detail.
        detail: String,
    },
    /// Observed privacy epoch does not match the authorized reader's projection epoch.
    PrivacyEpochStale {
        /// Expected authoritative privacy epoch.
        expected: u64,
        /// Stale epoch bound to the search checkpoint.
        observed: u64,
    },
    /// Storage I/O failure while reading or publishing durable search state.
    Io {
        /// Secret-free diagnostic detail.
        detail: String,
    },
}

/// Bounded $\mathbb{Z}[X]$ provenance semiring polynomial $\sum_i w_i \prod_{e \in D_i} x_e$.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProvenancePolynomial {
    /// Canonical map from monomial to non-zero signed integer multiplicity $w_i \in \mathbb{Z}$.
    pub terms: BTreeMap<Monomial, i64>,
}

impl ProvenancePolynomial {
    /// Additive identity $0$ (absent / retracted row).
    #[must_use]
    pub const fn zero() -> Self {
        Self {
            terms: BTreeMap::new(),
        }
    }

    /// Single-term polynomial $w \cdot m$ enforcing default constitutional degree cap.
    pub fn single(monomial: Monomial, weight: i64) -> Result<Self, ProvenanceError> {
        Self::single_with_budget(monomial, weight, ProvenanceBudget::default())
    }

    /// Single-term polynomial $w \cdot m$ enforcing an explicit [`ProvenanceBudget`].
    pub fn single_with_budget(
        monomial: Monomial,
        weight: i64,
        budget: ProvenanceBudget,
    ) -> Result<Self, ProvenanceError> {
        if monomial.degree() > budget.max_degree {
            return Err(ProvenanceError::DegreeOverflow {
                degree: monomial.degree(),
                max_degree: budget.max_degree,
            });
        }
        let mut p = Self::zero();
        if weight != 0 {
            p.terms.insert(monomial, weight);
        }
        Ok(p)
    }

    /// Returns `true` iff this polynomial is identically $0$ (row retracted/absent).
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.terms.is_empty()
    }

    /// Total net multiplicity $\sum_i w_i$ evaluated at all variables $x_e = 1$.
    #[must_use]
    pub fn net_weight(&self) -> i64 {
        self.terms
            .values()
            .fold(0i64, |acc, &w| acc.saturating_add(w))
    }

    /// Abelian group addition $P + Q$ in $\mathbb{Z}[X]$, pruning zero-canceled monomials.
    pub fn add_checked(&self, other: &Self) -> Result<Self, ProvenanceError> {
        self.add_checked_with_budget(other, ProvenanceBudget::default())
    }

    /// Abelian group addition $P + Q$ in $\mathbb{Z}[X]$ enforcing an explicit [`ProvenanceBudget`].
    pub fn add_checked_with_budget(
        &self,
        other: &Self,
        budget: ProvenanceBudget,
    ) -> Result<Self, ProvenanceError> {
        let mut out = self.terms.clone();
        for (m, &w) in &other.terms {
            if m.degree() > budget.max_degree {
                return Err(ProvenanceError::DegreeOverflow {
                    degree: m.degree(),
                    max_degree: budget.max_degree,
                });
            }
            let next = out.get(m).copied().unwrap_or(0).saturating_add(w);
            if next == 0 {
                out.remove(m);
            } else {
                out.insert(m.clone(), next);
            }
        }
        if out.len() > budget.max_monomials {
            return Err(ProvenanceError::MonomialOverflow {
                count: out.len(),
                max_monomials: budget.max_monomials,
            });
        }
        Ok(Self { terms: out })
    }

    /// Semiring multiplication $P \cdot Q$ in $\mathbb{Z}[X]$ (distributive over $+$).
    pub fn mul_checked(&self, other: &Self) -> Result<Self, ProvenanceError> {
        let mut out: BTreeMap<Monomial, i64> = BTreeMap::new();
        for (ma, &wa) in &self.terms {
            for (mb, &wb) in &other.terms {
                let prod_m = ma.mul_checked(mb)?;
                let prod_w = wa.saturating_mul(wb);
                let next = out
                    .get(&prod_m)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(prod_w);
                if next == 0 {
                    out.remove(&prod_m);
                } else {
                    out.insert(prod_m, next);
                }
                if out.len() > MAX_PROVENANCE_MONOMIALS {
                    return Err(ProvenanceError::MonomialOverflow {
                        count: out.len(),
                        max_monomials: MAX_PROVENANCE_MONOMIALS,
                    });
                }
            }
        }
        Ok(Self { terms: out })
    }

    /// Instant $O(|P|)$ counterfactual / retraction substitution $x_k \mapsto 0$.
    ///
    /// Every monomial containing `var_name` annihilates to $0$. If the resulting polynomial is
    /// identically zero (`is_zero() == true`), the derived search hit MUST be retracted!
    #[must_use]
    pub fn substitute_zero(&self, var_name: &str) -> Self {
        let mut out = BTreeMap::new();
        for (m, &w) in &self.terms {
            if !m.variables.iter().any(|v| v == var_name) {
                out.insert(m.clone(), w);
            }
        }
        Self { terms: out }
    }

    /// Computes common factors present across EVERY surviving positive monomial (`INV-055`).
    ///
    /// If non-empty, every derivation path depends on these shared failure domains (e.g.,
    /// `"poe:switch-north"`), preventing false multi-source corroboration!
    #[must_use]
    pub fn common_failure_domains(&self) -> BTreeSet<String> {
        let positive: Vec<&Monomial> = self
            .terms
            .iter()
            .filter_map(|(m, &w)| (w > 0).then_some(m))
            .collect();
        let Some(first) = positive.first() else {
            return BTreeSet::new();
        };
        let mut common: BTreeSet<String> = first.variables.iter().cloned().collect();
        for m in &positive[1..] {
            let cur: BTreeSet<String> = m.variables.iter().cloned().collect();
            common.retain(|v| cur.contains(v));
        }
        common
    }

    /// Formats the polynomial equation for Galaxy-Brain `explain --what-if` Transparency Cards.
    #[must_use]
    pub fn format_equation(&self) -> String {
        if self.terms.is_empty() {
            return "0".to_owned();
        }
        self.terms
            .iter()
            .map(|(m, &w)| format!("{w}*{}", m.format_expr()))
            .collect::<Vec<_>>()
            .join(" + ")
    }
}

/// One committed `EvidenceDeltaBatch` event ingested by the live DBSP search index.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SearchDeltaOp {
    /// Insert or reinforce a search document bound to a provenance monomial and model generation.
    UpsertDocument {
        /// Stable document / event ID.
        doc_id: String,
        /// Indexed text tokens (already redacted for privacy).
        tokens: Vec<String>,
        /// Quantized embedding vector (pinned to `model_generation`).
        embedding_q15: Vec<i16>,
        /// Immutable embedding model generation ID.
        model_generation: String,
        /// Source provenance monomial (camera, failure domain, evidence digest).
        provenance: Monomial,
        /// Positive Z-set weight (`+1` typical).
        weight: i64,
    },
    /// Exact negative-weight retraction on privacy mask tightening, revocation, or deletion (`NS-8`).
    RetractSource {
        /// Source or evidence digest indeterminate being withdrawn (`x_k -> 0`).
        source_var: String,
        /// Explicit retraction reason (`"deletion_tombstone"`, `"privacy_mask"`, `"revocation"`).
        reason: String,
    },
    /// Record an advisory operational-memory trauma penalty (NEVER overrides canonical evidence!).
    RecordTraumaPenalty {
        /// Pattern / sensor key that experienced a false alarm.
        pattern_key: String,
        /// Penalty in basis points (`0..=5_000`, capped so it can never suppress high-loss worlds).
        penalty_bps: u16,
        /// Provenance monomial linking the trauma event to audited feedback.
        provenance: Monomial,
    },
}

/// Ordered batch committed at a specific canonical `authority_anchor` sequence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchDeltaBatch {
    /// Monotonic canonical ledger sequence number.
    pub anchor_seq: u64,
    /// Operations committed in this batch.
    pub ops: Vec<SearchDeltaOp>,
}

/// Indexed document entry maintained incrementally by DBSP.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexedSearchDoc {
    /// Stable document ID.
    pub doc_id: String,
    /// Distinct indexed tokens.
    pub tokens: BTreeSet<String>,
    /// Quantized semantic vector (pinned to index's `model_generation`).
    pub embedding_q15: Vec<i16>,
    /// Full $\mathbb{Z}[X]$ provenance polynomial over all supporting sources.
    pub provenance: ProvenancePolynomial,
}

/// High-water alignment status surfaced on `SituationCapsule` / `AgentResponseEnvelope`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SearchHighWaterStatus {
    /// `search_high_water == authority_anchor` (exact alignment).
    Aligned {
        /// Anchor sequence.
        anchor_seq: u64,
    },
    /// `search_high_water < authority_anchor` (explicit lag — NEVER silent partial truth!).
    Lagging {
        /// Current search high-water sequence.
        search_high_water: u64,
        /// Current authoritative ledger sequence.
        authority_anchor: u64,
    },
    /// Degraded due to polynomial overflow or corrupt checkpoint; cold rebuild required.
    DegradedNeedsColdRebuild {
        /// Last valid high-water sequence before degradation.
        last_valid_seq: u64,
    },
}

/// Cross-plane retraction witness required before deletion closure can certify completion (`RC-92`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeletionClosureWitness {
    /// Retracted source variable / evidence digest.
    pub retracted_source: String,
    /// Anchor sequence of the deletion tombstone.
    pub deletion_anchor_seq: u64,
    /// Search index high-water sequence at verification time.
    pub search_high_water_seq: u64,
    /// Number of surviving references in postings, embeddings, and trauma memory (MUST be `0`).
    pub surviving_references: usize,
    /// True iff `search_high_water_seq >= deletion_anchor_seq && surviving_references == 0`.
    pub certified_retracted: bool,
    /// Canonical SHA-256 checkpoint digest binding the proof.
    pub checkpoint_digest: ContentDigest,
}

/// Differential equivalence witness verifying $\mathcal{I}(\mathcal{D}(Q(S))) = Q(S)$ vs cold rebuild.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DbspDifferentialWitness {
    /// Anchor sequence verified.
    pub anchor_seq: u64,
    /// Incremental DBSP state digest.
    pub incremental_digest: ContentDigest,
    /// Cold from-genesis rebuild state digest.
    pub cold_rebuild_digest: ContentDigest,
    /// True iff `incremental_digest == cold_rebuild_digest`.
    pub byte_identical: bool,
}

/// Galaxy-Brain transparency card emitted on `explain --what-if` for a search hit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchProvenanceCard {
    /// Document ID explained.
    pub doc_id: String,
    /// Full $\mathbb{Z}[X]$ polynomial equation.
    pub polynomial_equation: String,
    /// Shared failure domains present across EVERY supporting derivation (`INV-055`).
    pub shared_failure_domains: BTreeSet<String>,
    /// Advisory trauma penalty applied (strictly `advisory`, never suppresses protected worlds).
    pub advisory_trauma_penalty_bps: u16,
    /// Provenance class (`"advisory"` for memory/search, never `"canonical"`).
    pub provenance_class: &'static str,
    /// Always `false`: search/memory NEVER grants effect authority.
    pub grants_effect_authority: bool,
}

/// Live DBSP $\mathcal{Z}$-set incremental search + operational memory + trauma guard index (`RC-92`).
#[derive(Clone, Debug)]
pub struct DbspSearchIndex {
    model_generation: String,
    search_high_water: u64,
    applied_frame_seq: u64,
    authority_root: ContentDigest,
    policy_epoch: u64,
    privacy_epoch: u64,
    budget: ProvenanceBudget,
    degraded_cold_rebuild_required: bool,
    docs: BTreeMap<String, IndexedSearchDoc>,
    /// Inverted posting Z-set: `token -> { doc_id -> net_weight }`.
    postings: BTreeMap<String, BTreeMap<String, i64>>,
    /// Advisory trauma penalties: `pattern_key -> (penalty_bps, ProvenancePolynomial)`.
    trauma_penalties: BTreeMap<String, (u16, ProvenancePolynomial)>,
}

impl DbspSearchIndex {
    /// Creates an empty anchor-pinned DBSP search index locked to one immutable `model_generation`.
    #[must_use]
    pub fn new(model_generation: impl Into<String>) -> Self {
        Self::with_budget(model_generation, ProvenanceBudget::default())
    }

    /// Creates an empty anchor-pinned DBSP search index with an explicit [`ProvenanceBudget`].
    #[must_use]
    pub fn with_budget(model_generation: impl Into<String>, budget: ProvenanceBudget) -> Self {
        Self {
            model_generation: model_generation.into(),
            search_high_water: 0,
            applied_frame_seq: 0,
            authority_root: ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]),
            policy_epoch: 1,
            privacy_epoch: 1,
            budget: ProvenanceBudget::new(budget.max_monomials, budget.max_degree),
            degraded_cold_rebuild_required: false,
            docs: BTreeMap::new(),
            postings: BTreeMap::new(),
            trauma_penalties: BTreeMap::new(),
        }
    }

    /// Returns the immutable model generation pinned to this index.
    #[must_use]
    pub fn model_generation(&self) -> &str {
        &self.model_generation
    }

    /// Returns the last committed `search_high_water` sequence.
    #[must_use]
    pub const fn search_high_water(&self) -> u64 {
        self.search_high_water
    }

    /// Returns the monotonic durable delta frame sequence applied to this index (`0` if none).
    #[must_use]
    pub const fn applied_frame_seq(&self) -> u64 {
        self.applied_frame_seq
    }

    /// Advances the durable frame sequence after applying a verified `FSDL` frame.
    pub fn set_applied_frame_seq(&mut self, frame_seq: u64) {
        self.applied_frame_seq = self.applied_frame_seq.max(frame_seq);
    }

    /// Returns the canonical authority root digest bound to the latest applied batch.
    #[must_use]
    pub const fn authority_root(&self) -> ContentDigest {
        self.authority_root
    }

    /// Returns the policy epoch bound to the latest applied batch.
    #[must_use]
    pub const fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    /// Returns the privacy epoch bound to the latest applied batch.
    #[must_use]
    pub const fn privacy_epoch(&self) -> u64 {
        self.privacy_epoch
    }

    /// Returns the configured [`ProvenanceBudget`].
    #[must_use]
    pub const fn budget(&self) -> ProvenanceBudget {
        self.budget
    }

    /// Returns `true` iff polynomial overflow or corruption forced degraded cold-rebuild status.
    #[must_use]
    pub const fn is_degraded(&self) -> bool {
        self.degraded_cold_rebuild_required
    }

    /// Returns a read-only view of all live indexed documents.
    #[must_use]
    pub const fn docs(&self) -> &BTreeMap<String, IndexedSearchDoc> {
        &self.docs
    }

    /// Returns a read-only view of all active advisory trauma penalties.
    #[must_use]
    pub const fn trauma_penalties(&self) -> &BTreeMap<String, (u16, ProvenancePolynomial)> {
        &self.trauma_penalties
    }

    /// Updates anchor metadata without modifying documents (e.g. when a non-search ledger batch
    /// advances the canonical head cleanly).
    pub fn bind_anchor_metadata(
        &mut self,
        high_water: u64,
        authority_root: ContentDigest,
        policy_epoch: u64,
        privacy_epoch: u64,
    ) {
        self.search_high_water = self.search_high_water.max(high_water);
        self.authority_root = authority_root;
        self.policy_epoch = policy_epoch;
        self.privacy_epoch = privacy_epoch;
    }

    /// Compares `search_high_water` against `authority_anchor` (never hides lag!).
    #[must_use]
    pub const fn high_water_status(&self, authority_anchor: u64) -> SearchHighWaterStatus {
        if self.degraded_cold_rebuild_required {
            return SearchHighWaterStatus::DegradedNeedsColdRebuild {
                last_valid_seq: self.search_high_water,
            };
        }
        if self.search_high_water >= authority_anchor {
            SearchHighWaterStatus::Aligned {
                anchor_seq: authority_anchor,
            }
        } else {
            SearchHighWaterStatus::Lagging {
                search_high_water: self.search_high_water,
                authority_anchor,
            }
        }
    }

    /// Applies one committed `SearchDeltaBatch` while enforcing strict anchor-sequence continuity
    /// and atomically binding `(authority_root, policy_epoch, privacy_epoch)` (`RC-92`).
    ///
    /// When `require_contiguous` is `true`, any skipped sequence (`batch.anchor_seq !=
    /// search_high_water + 1`) is rejected fail-closed with [`ProvenanceError::SkippedBatch`].
    /// When `false`, out-of-order regressions (`batch.anchor_seq <= search_high_water`) are still
    /// rejected fail-closed.
    pub fn apply_batch_strict(
        &mut self,
        batch: &SearchDeltaBatch,
        authority_root: ContentDigest,
        policy_epoch: u64,
        privacy_epoch: u64,
        require_contiguous: bool,
    ) -> Result<(), ProvenanceError> {
        let expected_next = self.search_high_water.saturating_add(1);
        if require_contiguous {
            if batch.anchor_seq != expected_next {
                return Err(ProvenanceError::SkippedBatch {
                    expected_next_seq: expected_next,
                    observed_seq: batch.anchor_seq,
                });
            }
        } else if batch.anchor_seq < self.search_high_water {
            return Err(ProvenanceError::SkippedBatch {
                expected_next_seq: self.search_high_water,
                observed_seq: batch.anchor_seq,
            });
        }
        self.apply_batch(batch)?;
        self.authority_root = authority_root;
        self.policy_epoch = policy_epoch;
        self.privacy_epoch = privacy_epoch;
        Ok(())
    }

    /// Applies one committed `SearchDeltaBatch` incrementally.
    ///
    /// On polynomial monomial/degree overflow, marks `degraded_cold_rebuild_required = true`
    /// and fails closed so callers trigger deterministic cold rebuild from the canonical ledger.
    pub fn apply_batch(&mut self, batch: &SearchDeltaBatch) -> Result<(), ProvenanceError> {
        let mut next = self.clone();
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
                    if model_generation != &next.model_generation {
                        return Err(ProvenanceError::ModelGenerationMismatch {
                            expected: next.model_generation.clone(),
                            observed: model_generation.clone(),
                        });
                    }
                    let delta_poly = match ProvenancePolynomial::single_with_budget(
                        provenance.clone(),
                        *weight,
                        next.budget,
                    ) {
                        Ok(p) => p,
                        Err(err) => {
                            self.degraded_cold_rebuild_required = true;
                            return Err(err);
                        }
                    };
                    let token_set: BTreeSet<String> = tokens.iter().cloned().collect();
                    let next_poly = if let Some(existing) = next.docs.get(doc_id) {
                        match existing
                            .provenance
                            .add_checked_with_budget(&delta_poly, next.budget)
                        {
                            Ok(p) => p,
                            Err(err) => {
                                self.degraded_cold_rebuild_required = true;
                                return Err(err);
                            }
                        }
                    } else {
                        delta_poly
                    };

                    if next_poly.is_zero() || next_poly.net_weight() <= 0 {
                        next.remove_doc_postings(doc_id);
                        next.docs.remove(doc_id);
                    } else {
                        next.remove_doc_postings(doc_id);
                        let net = next_poly.net_weight();
                        for tok in &token_set {
                            next.postings
                                .entry(tok.clone())
                                .or_default()
                                .insert(doc_id.clone(), net);
                        }
                        next.docs.insert(
                            doc_id.clone(),
                            IndexedSearchDoc {
                                doc_id: doc_id.clone(),
                                tokens: token_set,
                                embedding_q15: embedding_q15.clone(),
                                provenance: next_poly,
                            },
                        );
                    }
                }
                SearchDeltaOp::RetractSource { source_var, .. } => {
                    // Algebraic x_k -> 0 retraction across ALL documents AND trauma memory!
                    let doc_ids: Vec<String> = next.docs.keys().cloned().collect();
                    for doc_id in doc_ids {
                        let Some(doc) = next.docs.get_mut(&doc_id) else {
                            continue;
                        };
                        let substituted = doc.provenance.substitute_zero(source_var);
                        if substituted.is_zero() || substituted.net_weight() <= 0 {
                            next.docs.remove(&doc_id);
                            next.remove_doc_postings(&doc_id);
                        } else {
                            let net = substituted.net_weight();
                            doc.provenance = substituted;
                            let toks: Vec<String> = doc.tokens.iter().cloned().collect();
                            for tok in toks {
                                if let Some(bucket) = next.postings.get_mut(&tok) {
                                    bucket.insert(doc_id.clone(), net);
                                }
                            }
                        }
                    }

                    let trauma_keys: Vec<String> = next.trauma_penalties.keys().cloned().collect();
                    for key in trauma_keys {
                        let Some((_, poly)) = next.trauma_penalties.get_mut(&key) else {
                            continue;
                        };
                        let substituted = poly.substitute_zero(source_var);
                        if substituted.is_zero() || substituted.net_weight() <= 0 {
                            next.trauma_penalties.remove(&key);
                        } else {
                            *poly = substituted;
                        }
                    }
                }
                SearchDeltaOp::RecordTraumaPenalty {
                    pattern_key,
                    penalty_bps,
                    provenance,
                } => {
                    // Cap advisory trauma penalty at 5_000 bps so it can NEVER zero out or
                    // suppress a protected high-loss world or canonical alert!
                    let capped_bps = (*penalty_bps).min(5_000);
                    let delta_poly = match ProvenancePolynomial::single_with_budget(
                        provenance.clone(),
                        1,
                        next.budget,
                    ) {
                        Ok(p) => p,
                        Err(err) => {
                            self.degraded_cold_rebuild_required = true;
                            return Err(err);
                        }
                    };
                    let next_poly =
                        if let Some((_, existing)) = next.trauma_penalties.get(pattern_key) {
                            match existing.add_checked_with_budget(&delta_poly, next.budget) {
                                Ok(p) => p,
                                Err(err) => {
                                    self.degraded_cold_rebuild_required = true;
                                    return Err(err);
                                }
                            }
                        } else {
                            delta_poly
                        };
                    next.trauma_penalties
                        .insert(pattern_key.clone(), (capped_bps, next_poly));
                }
            }
        }
        next.search_high_water = next.search_high_water.max(batch.anchor_seq);
        *self = next;
        Ok(())
    }

    fn remove_doc_postings(&mut self, doc_id: &str) {
        let mut empty_tokens = Vec::new();
        for (tok, bucket) in &mut self.postings {
            bucket.remove(doc_id);
            if bucket.is_empty() {
                empty_tokens.push(tok.clone());
            }
        }
        for tok in empty_tokens {
            self.postings.remove(&tok);
        }
    }

    /// Rebuilds a fresh [`DbspSearchIndex`] from genesis over the canonical batch sequence
    /// and verifies exact byte-identical differential equivalence $\mathcal{I}(\mathcal{D}(Q(S))) = Q(S)$.
    pub fn verify_differential_equivalence(
        &self,
        canonical_history: &[SearchDeltaBatch],
    ) -> Result<DbspDifferentialWitness, ProvenanceError> {
        let mut cold = Self::new(self.model_generation.clone());
        for batch in canonical_history {
            cold.apply_batch(batch)?;
        }
        let inc_digest = self.canonical_state_digest();
        let cold_digest = cold.canonical_state_digest();
        Ok(DbspDifferentialWitness {
            anchor_seq: self.search_high_water,
            incremental_digest: inc_digest,
            cold_rebuild_digest: cold_digest,
            byte_identical: inc_digest == cold_digest,
        })
    }

    /// Certifies the Cross-Plane Retraction Invariant for a deleted/revoked `source_var`.
    ///
    /// Refuses certification (`Err(DeletionClosureRefused)`) if `search_high_water < deletion_anchor_seq`,
    /// if the index is degraded, or if ANY surviving doc/posting/trauma row references `source_var`!
    pub fn certify_deletion_closure(
        &self,
        retracted_source: &str,
        deletion_anchor_seq: u64,
    ) -> Result<DeletionClosureWitness, ProvenanceError> {
        if self.degraded_cold_rebuild_required {
            return Err(ProvenanceError::DeletionClosureRefused {
                reason:
                    "search index is degraded and requires cold rebuild before deletion closure"
                        .to_owned(),
            });
        }
        let mut surviving = 0usize;
        for doc in self.docs.values() {
            if doc
                .provenance
                .terms
                .keys()
                .any(|m| m.variables.iter().any(|v| v == retracted_source))
            {
                surviving += 1;
            }
        }
        for (_, poly) in self.trauma_penalties.values() {
            if poly
                .terms
                .keys()
                .any(|m| m.variables.iter().any(|v| v == retracted_source))
            {
                surviving += 1;
            }
        }
        let certified = self.search_high_water >= deletion_anchor_seq && surviving == 0;
        let checkpoint_digest = self.canonical_state_digest();
        if !certified {
            return Err(ProvenanceError::DeletionClosureRefused {
                reason: format!(
                    "deletion closure uncertified: high_water={} < anchor={} or surviving_refs={}",
                    self.search_high_water, deletion_anchor_seq, surviving
                ),
            });
        }
        Ok(DeletionClosureWitness {
            retracted_source: retracted_source.to_owned(),
            deletion_anchor_seq,
            search_high_water_seq: self.search_high_water,
            surviving_references: surviving,
            certified_retracted: true,
            checkpoint_digest,
        })
    }

    /// Executes a deterministic lexical + semantic hybrid query returning `(doc_id, score_bps)`
    /// sorted descending by score then canonical `doc_id`.
    #[must_use]
    pub fn query_hybrid(
        &self,
        query_tokens: &[&str],
        query_embedding_q15: &[i16],
        pattern_key: Option<&str>,
    ) -> Vec<(String, i64)> {
        let trauma_bps = pattern_key
            .and_then(|k| self.trauma_penalties.get(k))
            .map_or(0u16, |(bps, _)| *bps);
        let mut scores: BTreeMap<String, i64> = BTreeMap::new();
        for tok in query_tokens {
            if let Some(bucket) = self.postings.get(*tok) {
                for (doc_id, &w) in bucket {
                    if w > 0 {
                        *scores.entry(doc_id.clone()).or_insert(0) += 1_000 * w;
                    }
                }
            }
        }
        for (doc_id, doc) in &self.docs {
            if !query_embedding_q15.is_empty()
                && doc.embedding_q15.len() == query_embedding_q15.len()
            {
                let dot: i64 = doc
                    .embedding_q15
                    .iter()
                    .zip(query_embedding_q15.iter())
                    .map(|(&a, &b)| i64::from(a) * i64::from(b))
                    .sum();
                let sem_bps = dot / 32_768;
                if sem_bps > 0 {
                    *scores.entry(doc_id.clone()).or_insert(0) += sem_bps;
                }
            }
        }
        // Apply capped advisory trauma penalty (never suppresses below 1 for matched canonical docs).
        let mut ranked: Vec<(String, i64)> = scores
            .into_iter()
            .map(|(doc_id, raw)| {
                let adj = raw - (raw * i64::from(trauma_bps)) / 10_000;
                (doc_id, adj.max(1))
            })
            .collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked
    }

    /// Explains one indexed document with a Galaxy-Brain [`SearchProvenanceCard`].
    #[must_use]
    pub fn explain_doc(
        &self,
        doc_id: &str,
        pattern_key: Option<&str>,
    ) -> Option<SearchProvenanceCard> {
        let doc = self.docs.get(doc_id)?;
        let trauma_bps = pattern_key
            .and_then(|k| self.trauma_penalties.get(k))
            .map_or(0u16, |(bps, _)| *bps);
        Some(SearchProvenanceCard {
            doc_id: doc.doc_id.clone(),
            polynomial_equation: doc.provenance.format_equation(),
            shared_failure_domains: doc.provenance.common_failure_domains(),
            advisory_trauma_penalty_bps: trauma_bps,
            provenance_class: "advisory",
            grants_effect_authority: false,
        })
    }

    /// Returns the number of live indexed documents.
    #[must_use]
    pub fn doc_count(&self) -> usize {
        self.docs.len()
    }

    /// Returns the canonical SHA-256 root-last checkpoint digest of the entire derived index state.
    #[must_use]
    pub fn canonical_state_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.search.dbsp_state.v1");
        enc.text(&self.model_generation);
        enc.u64(self.search_high_water);
        enc.bool(self.degraded_cold_rebuild_required);
        enc.u64(self.docs.len() as u64);
        for (doc_id, doc) in &self.docs {
            enc.text(doc_id);
            enc.u64(doc.tokens.len() as u64);
            for tok in &doc.tokens {
                enc.text(tok);
            }
            enc.u64(doc.embedding_q15.len() as u64);
            for &v in &doc.embedding_q15 {
                enc.i128(i128::from(v));
            }
            enc.u64(doc.provenance.terms.len() as u64);
            for (m, &w) in &doc.provenance.terms {
                enc.u64(m.variables.len() as u64);
                for var in &m.variables {
                    enc.text(var);
                }
                enc.i128(i128::from(w));
            }
        }
        enc.u64(self.trauma_penalties.len() as u64);
        for (key, (bps, poly)) in &self.trauma_penalties {
            enc.text(key);
            enc.u64(u64::from(*bps));
            enc.u64(poly.terms.len() as u64);
            for (m, &w) in &poly.terms {
                enc.u64(m.variables.len() as u64);
                for var in &m.variables {
                    enc.text(var);
                }
                enc.i128(i128::from(w));
            }
        }
        ContentDigest::sha256(&enc.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semiring_laws_and_retraction_substitution_work_exactly() {
        let a = ProvenancePolynomial::single(Monomial::var("cam:north"), 1).expect("a");
        let b = ProvenancePolynomial::single(Monomial::var("cam:south"), 1).expect("b");
        let c = ProvenancePolynomial::single(Monomial::var("poe:switch-1"), 1).expect("c");

        // Distributivity: (a + b) * c == a*c + b*c
        let lhs = a.add_checked(&b).expect("a+b").mul_checked(&c).expect("*c");
        let rhs = a
            .mul_checked(&c)
            .expect("a*c")
            .add_checked(&b.mul_checked(&c).expect("b*c"))
            .expect("sum");
        assert_eq!(lhs, rhs);

        // Shared failure domain automatically detected!
        assert_eq!(
            lhs.common_failure_domains(),
            BTreeSet::from(["poe:switch-1".to_owned()])
        );

        // Withdrawing cam:north leaves cam:south*poe:switch-1 alive; withdrawing poe:switch-1 retracts all!
        let after_north = lhs.substitute_zero("cam:north");
        assert!(!after_north.is_zero());
        let after_poe = lhs.substitute_zero("poe:switch-1");
        assert!(after_poe.is_zero());
    }
}
