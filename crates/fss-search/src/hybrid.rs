#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Capability- and privacy-redaction PRE-FILTERED hybrid BM25 + semantic trigram cosine + RRF
//! search (`IMP-FSEARCH-PROGRESS-001` / `RC-11`).
//!
//! Security guarantee:
//! - Every candidate document is checked against the caller's exact `granted_capabilities` and
//!   non-redacted visibility BEFORE tokenization, IDF calculation, BM25 scoring, semantic trigram
//!   scoring, facet counting, or snippet extraction!
//! - Unauthorized or redacted records NEVER influence IDF weights, facet counts, total-match
//!   counts, snippets, or rank scores of authorized documents!
//!
//! Semantic plane: `"cognition"` (read-only derived retrieval; grants zero effect authority and
//! never certifies physical absence).

use std::collections::{BTreeMap, BTreeSet};

use fss_core::ContentDigest;

/// RRF rank smoothing constant (`1 / (RRF_K + rank)`).
pub const RRF_K: f64 = 60.0;
/// BM25 term-frequency saturation parameter.
const BM25_K1: f64 = 1.2;
/// BM25 document-length normalization parameter.
const BM25_B: f64 = 0.75;

/// Searchable record family inside an FSS deployment.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SearchDocKind {
    /// Committed surveillance event record.
    Event,
    /// Immutable execution episode.
    Episode,
    /// Investigation case or finding.
    Investigation,
    /// Streaming semantic observer transcript capsule (`SSO-12`).
    ObserverTranscript,
    /// Typed agent handoff capsule.
    Handoff,
}

impl SearchDocKind {
    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Episode => "episode",
            Self::Investigation => "investigation",
            Self::ObserverTranscript => "observer_transcript",
            Self::Handoff => "handoff",
        }
    }
}

/// One candidate document submitted to the pre-filtered hybrid search engine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchDocument {
    /// Stable document identifier.
    pub doc_id: String,
    /// Record family.
    pub kind: SearchDocKind,
    /// Capability required to observe this document (`None` => baseline `CAP-AGENT-QUERY-001`).
    pub required_capability: String,
    /// Whether active privacy/deletion redaction suppresses this document.
    pub redacted: bool,
    /// Short title/header.
    pub title: String,
    /// Searchable text body.
    pub body: String,
    /// Content digest pinning exact provenance.
    pub content_digest: ContentDigest,
}

/// Caller authorization scope enforced STRICTLY BEFORE indexing/scoring/counting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchCapabilityScope {
    /// Exact capabilities held by the caller.
    pub granted_capabilities: BTreeSet<String>,
    /// Optional domain filter (`None` => all authorized kinds).
    pub kind_filter: Option<SearchDocKind>,
    /// Maximum hits returned (`1..=100`).
    pub top_k: usize,
}

/// One ranked search hit returned after pre-filtered BM25 + semantic RRF fusion.
#[derive(Clone, Debug, PartialEq)]
pub struct HybridSearchHit {
    /// Stable document identifier.
    pub doc_id: String,
    /// Record family.
    pub kind: SearchDocKind,
    /// Provenance digest.
    pub content_digest: ContentDigest,
    /// Reciprocal Rank Fusion score (computed strictly over authorized subset).
    pub rrf_score: f64,
    /// BM25 lexical score (computed strictly over authorized subset).
    pub bm25_score: f64,
    /// Character-trigram cosine semantic score (computed strictly over authorized subset).
    pub semantic_score: f64,
    /// Bounded safe snippet drawn exclusively from authorized text.
    pub snippet: String,
}

/// Complete capability-pre-filtered hybrid search result.
#[derive(Clone, Debug, PartialEq)]
pub struct HybridSearchResult {
    /// Ordered hits (highest RRF score first, deterministic tie-break by `doc_id`).
    pub hits: Vec<HybridSearchHit>,
    /// Per-kind facet counts computed STRICTLY over authorized, non-redacted matching documents.
    pub facet_counts: BTreeMap<String, usize>,
    /// Total authorized documents evaluated (NEVER reveals count of excluded/redacted records!).
    pub authorized_corpus_size: usize,
    /// Explicit honesty flag: search results never certify physical absence.
    pub certifies_absence: bool,
}

fn tokenize_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn trigram_vec(text: &str) -> BTreeMap<[u8; 3], f64> {
    let norm: Vec<u8> = text
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                b.to_ascii_lowercase()
            } else {
                b' '
            }
        })
        .collect();
    let mut counts: BTreeMap<[u8; 3], f64> = BTreeMap::new();
    for win in norm.windows(3) {
        let key = [win[0], win[1], win[2]];
        *counts.entry(key).or_insert(0.0) += 1.0;
    }
    counts
}

fn cosine_similarity(a: &BTreeMap<[u8; 3], f64>, b: &BTreeMap<[u8; 3], f64>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0_f64;
    for (k, va) in a {
        if let Some(vb) = b.get(k) {
            dot += va * vb;
        }
    }
    if dot <= 0.0 {
        return 0.0;
    }
    let norm_a = a.values().map(|v| v * v).sum::<f64>().sqrt();
    let norm_b = b.values().map(|v| v * v).sum::<f64>().sqrt();
    if norm_a == 0.0 || norm_b == 0.0 {
        0.0
    } else {
        dot / (norm_a * norm_b)
    }
}

/// Executes strictly capability- and privacy-PRE-FILTERED hybrid BM25 + semantic trigram RRF search.
///
/// Any document that is `redacted == true` OR whose `required_capability` is absent from
/// `scope.granted_capabilities` is discarded BEFORE tokenization, IDF computation, scoring,
/// ranking, or facet counting. Adding or modifying unauthorized/redacted documents produces
/// BIT-IDENTICAL output (`hits`, `rrf_score`, `bm25_score`, `semantic_score`, `facet_counts`,
/// and `authorized_corpus_size`).
#[must_use]
pub fn search_hybrid_prefiltered(
    corpus: &[SearchDocument],
    query: &str,
    scope: &SearchCapabilityScope,
) -> HybridSearchResult {
    // 1. MANDATORY PRE-FILTER BEFORE ANY INDEXING, IDF, SCORING, OR FACET COUNTING!
    let authorized: Vec<&SearchDocument> = corpus
        .iter()
        .filter(|doc| {
            !doc.redacted
                && scope
                    .granted_capabilities
                    .contains(&doc.required_capability)
                && scope.kind_filter.is_none_or(|k| k == doc.kind)
        })
        .collect();

    let n = authorized.len();
    let top_k = scope.top_k.clamp(1, 100);
    let q_terms = tokenize_words(query);
    let q_trigrams = trigram_vec(query);

    if n == 0 || (q_terms.is_empty() && q_trigrams.is_empty()) {
        return HybridSearchResult {
            hits: Vec::new(),
            facet_counts: BTreeMap::new(),
            authorized_corpus_size: n,
            certifies_absence: false,
        };
    }

    // 2. Tokenize authorized corpus ONLY and compute BM25 document frequencies strictly over `authorized`.
    let mut doc_tokens: Vec<Vec<String>> = Vec::with_capacity(n);
    let mut df: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_len = 0_usize;
    for doc in &authorized {
        let combined = format!("{} {}", doc.title, doc.body);
        let tokens = tokenize_words(&combined);
        total_len += tokens.len();
        let unique: BTreeSet<&str> = tokens.iter().map(String::as_str).collect();
        for term in unique {
            *df.entry(term.to_owned()).or_insert(0) += 1;
        }
        doc_tokens.push(tokens);
    }
    let avg_dl = (total_len as f64 / n as f64).max(1.0);

    // 3. Score BM25 and semantic trigram cosine over `authorized` ONLY.
    let mut bm25_scores: Vec<(usize, f64)> = Vec::with_capacity(n);
    let mut sem_scores: Vec<(usize, f64)> = Vec::with_capacity(n);

    for (idx, doc) in authorized.iter().enumerate() {
        let tokens = &doc_tokens[idx];
        let dl = tokens.len() as f64;
        let mut tf_map: BTreeMap<&str, usize> = BTreeMap::new();
        for t in tokens {
            *tf_map.entry(t.as_str()).or_insert(0) += 1;
        }
        let mut bm25 = 0.0_f64;
        for qt in &q_terms {
            if let Some(&tf) = tf_map.get(qt.as_str()) {
                let doc_freq = *df.get(qt.as_str()).unwrap_or(&0) as f64;
                let idf = (((n as f64) - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0).ln();
                let tf_f = tf as f64;
                let denom = tf_f + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / avg_dl));
                bm25 += idf * ((tf_f * (BM25_K1 + 1.0)) / denom.max(1e-9));
            }
        }
        let combined = format!("{} {}", doc.title, doc.body);
        let sem = cosine_similarity(&q_trigrams, &trigram_vec(&combined));

        bm25_scores.push((idx, bm25));
        sem_scores.push((idx, sem));
    }

    // 4. Deterministic rank order for lexical and semantic lists (tie-break by doc_id).
    let cmp_score = |a: &(usize, f64), b: &(usize, f64)| {
        b.1.total_cmp(&a.1)
            .then_with(|| authorized[a.0].doc_id.cmp(&authorized[b.0].doc_id))
    };
    let mut bm25_ranked = bm25_scores.clone();
    bm25_ranked.sort_by(cmp_score);
    let mut sem_ranked = sem_scores.clone();
    sem_ranked.sort_by(cmp_score);

    let mut bm25_rank = vec![usize::MAX; n];
    for (rank, &(idx, score)) in bm25_ranked.iter().enumerate() {
        if score > 0.0 {
            bm25_rank[idx] = rank + 1;
        }
    }
    let mut sem_rank = vec![usize::MAX; n];
    for (rank, &(idx, score)) in sem_ranked.iter().enumerate() {
        if score > 0.0 {
            sem_rank[idx] = rank + 1;
        }
    }

    // 5. Reciprocal Rank Fusion + facet counting strictly over matching authorized records.
    let mut hits: Vec<HybridSearchHit> = Vec::new();
    let mut facet_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, doc) in authorized.iter().enumerate() {
        let b_score = bm25_scores[idx].1;
        let s_score = sem_scores[idx].1;
        if b_score <= 0.0 && s_score <= 0.05 {
            continue;
        }
        let mut rrf = 0.0_f64;
        if bm25_rank[idx] != usize::MAX {
            rrf += 1.0 / (RRF_K + bm25_rank[idx] as f64);
        }
        if sem_rank[idx] != usize::MAX {
            rrf += 1.0 / (RRF_K + sem_rank[idx] as f64);
        }
        *facet_counts
            .entry(doc.kind.as_str().to_owned())
            .or_insert(0) += 1;
        let snippet: String = doc.body.chars().take(160).collect();
        hits.push(HybridSearchHit {
            doc_id: doc.doc_id.clone(),
            kind: doc.kind,
            content_digest: doc.content_digest,
            rrf_score: rrf,
            bm25_score: b_score,
            semantic_score: s_score,
            snippet,
        });
    }

    hits.sort_by(|a, b| {
        b.rrf_score
            .total_cmp(&a.rrf_score)
            .then_with(|| a.doc_id.cmp(&b.doc_id))
    });
    hits.truncate(top_k);

    HybridSearchResult {
        hits,
        facet_counts,
        authorized_corpus_size: n,
        certifies_absence: false,
    }
}
