#![forbid(unsafe_code)]
//! First-party pure-Rust admission contract suite for `INT-FSEARCH-001` (`frankensearch`):
//! - `IMP-FSEARCH-PROGRESS-001` (`fss-x4a.27.13`): capability/privacy pre-filtered progressive
//!   retrieval over immutable pinned generations; recall/absence is uncertified without a complete
//!   coverage certificate.
//! - `IMP-FSEARCH-QUILL-001` (`fss-x4a.27.14`): searchable delta vs durable seal, ordered ranges,
//!   provisional deltas are non-durable, revocation/cancellation fail closed.
//! - `IMP-FSEARCH-GAUNTLET-001` (`fss-x4a.27.12`): pinned-oracle divergence ledger, explicit
//!   intentional-divergence registry enforcement, model-space identity separation, and same-binary
//!   semantic receipts.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    BatchId, CanonicalEncoder, CaptureInterval, Completeness, ContentDigest, CoverageContinuity,
    CoverageStopReason, CoverageWitness, EvidenceDelta, ObjectId, Plane, TimestampNs,
};
use fss_ledger::{DurableReferenceLedger as Ledger, IncompleteTailPolicy};
use fss_object::{HostSpoolIo, SpoolLimits, StagingSpool};
use fss_search::hybrid::{
    SearchCapabilityScope, SearchDocKind, SearchDocument, search_hybrid_prefiltered,
};
use fss_search::{
    Access, CoverageDecision, CoverageGap, CoverageInput, Error, Generation, Projection, Query,
    Stop, Visibility,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static NEXT_LAB_ID: AtomicU64 = AtomicU64::new(1);

const SPOOL_LIMITS: SpoolLimits = SpoolLimits::new(1024, 32 << 20, 2 << 20, 2048);

struct TempLab(PathBuf);

impl TempLab {
    fn create(tag: &str) -> std::io::Result<Self> {
        let n = NEXT_LAB_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fss-imp-fsearch-{tag}-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn ledger(&self) -> Result<Ledger, Box<dyn std::error::Error>> {
        Ok(Ledger::open(
            self.0.join("ledger"),
            "site:fsearch-lab",
            IncompleteTailPolicy::Reject,
        )?)
    }

    fn spool(&self) -> Result<StagingSpool, Box<dyn std::error::Error>> {
        Ok(StagingSpool::open_with_verified_recovery(
            self.0.join("index"),
            SPOOL_LIMITS,
            Arc::new(HostSpoolIo),
        )?)
    }
}

impl Drop for TempLab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn dig(label: &str) -> ContentDigest {
    ContentDigest::sha256(label.as_bytes())
}

fn append_objects(ledger: &mut Ledger, entries: &[(u32, &str)], ts: i128) -> TestResult {
    let seq = ledger.current().anchor.commit_sequence + 1;
    let mut records = Vec::with_capacity(entries.len());
    for &(idx, family) in entries {
        let id = ObjectId::parse(format!("obj:fsearch-{idx:03}"))?;
        let prior = ledger.current().objects.get(&id).map(|r| r.generation);
        records.push(EvidenceDelta {
            delta_id: format!("delta-{seq}-{idx}"),
            family: family.to_owned(),
            object_id: id,
            prior_generation: prior,
            new_generation: prior.unwrap_or(0) + 1,
            validity: CaptureInterval::new(TimestampNs(ts), TimestampNs(ts + 10))?,
            plane: Plane::Authority,
            payload_digest: dig(&format!("payload-{seq}-{idx}-{family}")),
            witness_digest: None,
            operation_id: None,
        });
    }
    let batch =
        ledger.prepare_batch(BatchId::parse(format!("batch:fsearch-{seq}"))?, records, [])?;
    ledger.append(batch)?;
    Ok(())
}

fn make_doc(
    id: &str,
    kind: SearchDocKind,
    cap: &str,
    redacted: bool,
    title: &str,
    body: &str,
) -> SearchDocument {
    SearchDocument {
        doc_id: id.to_owned(),
        kind,
        required_capability: cap.to_owned(),
        redacted,
        title: title.to_owned(),
        body: body.to_owned(),
        content_digest: dig(&format!("{id}:{title}:{body}")),
    }
}

/// Pinned-oracle divergence disposition enforcing `IMP-FSEARCH-GAUNTLET-001` failure boundary:
/// "Oracle behavior may itself be undesirable; intentional divergences require explicit registry entries."
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DivergenceDisposition {
    Agree,
    RegisteredIntentionalDivergence,
    UnregisteredDivergenceBlocked,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct IntentionalDivergenceEntry {
    case_id: String,
    oracle_space_id: String,
    substitute_space_id: String,
    rationale: String,
}

fn evaluate_gauntlet_case(
    case_id: &str,
    oracle_space_id: &str,
    substitute_space_id: &str,
    oracle_top_ids: &[String],
    substitute_top_ids: &[String],
    intentional_registry: &[IntentionalDivergenceEntry],
) -> Result<(DivergenceDisposition, ContentDigest), &'static str> {
    if oracle_space_id != substitute_space_id {
        return Err("ERR-MODEL-SPACE-MISMATCH:silent_embedding_space_fallback_forbidden");
    }
    let disposition = if oracle_top_ids == substitute_top_ids {
        DivergenceDisposition::Agree
    } else if intentional_registry.iter().any(|e| {
        e.case_id == case_id
            && e.oracle_space_id == oracle_space_id
            && e.substitute_space_id == substitute_space_id
            && !e.rationale.trim().is_empty()
    }) {
        DivergenceDisposition::RegisteredIntentionalDivergence
    } else {
        DivergenceDisposition::UnregisteredDivergenceBlocked
    };
    let mut enc = CanonicalEncoder::new();
    enc.text("imp_fsearch_gauntlet_receipt");
    enc.text(case_id);
    enc.text(oracle_space_id);
    enc.text(match disposition {
        DivergenceDisposition::Agree => "agree",
        DivergenceDisposition::RegisteredIntentionalDivergence => "registered_intentional",
        DivergenceDisposition::UnregisteredDivergenceBlocked => "unregistered_blocked",
    });
    enc.u64(oracle_top_ids.len() as u64);
    for id in oracle_top_ids {
        enc.text(id);
    }
    enc.u64(substitute_top_ids.len() as u64);
    for id in substitute_top_ids {
        enc.text(id);
    }
    Ok((disposition, ContentDigest::sha256(&enc.finish())))
}

#[test]
fn imp_fsearch_progress_001_prefiltered_noninterference_and_uncertified_absence_boundary()
-> TestResult {
    // 1. Pre-filtered noninterference: unauthorized & redacted documents MUST produce BIT-IDENTICAL
    //    hits, BM25 scores, semantic scores, RRF scores, facet counts, and corpus size.
    let base_corpus = vec![
        make_doc(
            "doc:001",
            SearchDocKind::Event,
            "CAP-AGENT-QUERY-001",
            false,
            "North gate delivery truck",
            "Verified truck arrival at north driveway gate camera with clear plate.",
        ),
        make_doc(
            "doc:002",
            SearchDocKind::Investigation,
            "CAP-AGENT-QUERY-001",
            false,
            "Driveway motion review",
            "Routine parcel delivery near north gate; no perimeter breach.",
        ),
    ];
    let mut augmented_corpus = base_corpus.clone();
    augmented_corpus.push(make_doc(
        "doc:secret-admin",
        SearchDocKind::Investigation,
        "CAP-ADMIN-RESTRICTED-999",
        false,
        "North gate secret truck investigation",
        "north gate truck delivery truck delivery secret unauthorized record",
    ));
    augmented_corpus.push(make_doc(
        "doc:redacted-003",
        SearchDocKind::Event,
        "CAP-AGENT-QUERY-001",
        true,
        "North gate redacted truck event",
        "north gate delivery truck redacted privacy masked record",
    ));

    let scope = SearchCapabilityScope {
        granted_capabilities: BTreeSet::from(["CAP-AGENT-QUERY-001".to_owned()]),
        kind_filter: None,
        top_k: 10,
    };

    let res_base = search_hybrid_prefiltered(&base_corpus, "north gate truck", &scope);
    let res_aug = search_hybrid_prefiltered(&augmented_corpus, "north gate truck", &scope);
    assert_eq!(
        res_base, res_aug,
        "unauthorized/redacted rows must have zero observable effect"
    );
    assert_eq!(res_base.authorized_corpus_size, 2);
    assert!(!res_base.certifies_absence);
    assert_eq!(res_base.hits.len(), 2);

    // Empty hybrid search NEVER certifies physical absence.
    let res_empty = search_hybrid_prefiltered(&base_corpus, "nonexistent_zebra_token", &scope);
    assert!(res_empty.hits.is_empty());
    assert!(!res_empty.certifies_absence);

    // 2. Exact metadata absence review MUST refuse certification without an exact CoverageWitness
    //    and durable seal (`IMP-FSEARCH-PROGRESS-001` failure boundary).
    let lab = TempLab::create("progress")?;
    let mut ledger = lab.ledger()?;
    let mut spool = lab.spool()?;
    append_objects(&mut ledger, &[(1, "coverage"), (2, "coverage")], 100)?;
    let ids: BTreeSet<ObjectId> = [
        ObjectId::parse("obj:fsearch-001")?,
        ObjectId::parse("obj:fsearch-002")?,
    ]
    .into_iter()
    .collect();
    let proj = Projection::new(&ledger.current().anchor, dig("grant-progress"), ids.clone())?;
    let access = Access {
        projection: &proj,
        check: &|| Ok(()),
    };
    let absent_query = Query {
        family: "source_evidence",
        limit: 8,
        max_postings: 256,
    };
    let index_gen = Generation::empty(&ledger, access)?.advance(&ledger, access)?;
    let prov_ans = index_gen.search(&ledger, access, absent_query)?;
    assert_eq!(prov_ans.visibility, Visibility::Provisional);

    // Missing witness -> Uncertified(Missing)
    let (_, d_missing) = index_gen.review(&ledger, access, absent_query, CoverageInput::Missing)?;
    assert_eq!(
        d_missing,
        CoverageDecision::Uncertified(CoverageGap::Missing)
    );

    // Restricted scope -> Uncertified(Restricted)
    let (_, d_restricted) =
        index_gen.review(&ledger, access, absent_query, CoverageInput::Restricted)?;
    assert_eq!(
        d_restricted,
        CoverageDecision::Uncertified(CoverageGap::Restricted)
    );

    // Build complete witness against provisional generation -> Uncertified(Provisional)!
    let domain: BTreeSet<String> = ids.iter().map(|id| id.as_str().to_owned()).collect();
    let witness_prov = CoverageWitness {
        anchor: ledger.current().anchor.clone(),
        authorized_domain: domain.clone(),
        observed_domain: domain.clone(),
        excluded_domain: BTreeSet::new(),
        continuity: CoverageContinuity::Continuous,
        completeness: Completeness::Complete,
        stop_reason: CoverageStopReason::Complete,
        authorized_generation: ledger.current().anchor.commit_sequence,
        observed_generation: ledger.current().anchor.commit_sequence,
        negative_predicate: prov_ans.coverage_predicate(),
    };
    let approved_prov = witness_prov.witness_digest();
    let (_, d_prov) = index_gen.review(
        &ledger,
        access,
        absent_query,
        CoverageInput::Attested {
            witness: &witness_prov,
            approved: approved_prov,
            spool: &spool,
            max_keys: 16,
        },
    )?;
    assert_eq!(
        d_prov,
        CoverageDecision::Uncertified(CoverageGap::Provisional),
        "provisional unsealed delta must never certify absence"
    );

    // Seal durably, re-issue exact predicate witness -> Certified(AbsenceCertificate)!
    let (sealed, _sealed_root) =
        index_gen.seal(&ledger, access, ledger.head_history_root(), &mut spool)?;
    let sealed_ans = sealed.search(&ledger, access, absent_query)?;
    let witness_sealed = CoverageWitness {
        negative_predicate: sealed_ans.coverage_predicate(),
        ..witness_prov
    };
    let approved_sealed = witness_sealed.witness_digest();
    let (_, d_cert) = sealed.review(
        &ledger,
        access,
        absent_query,
        CoverageInput::Attested {
            witness: &witness_sealed,
            approved: approved_sealed,
            spool: &spool,
            max_keys: 16,
        },
    )?;
    match d_cert {
        CoverageDecision::Certified(cert) => {
            assert_eq!(cert.witness(), approved_sealed);
            assert_eq!(cert.keys_checked(), 2);
        }
        other => return Err(format!("expected Certified, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn imp_fsearch_quill_001_provisional_deltas_non_durable_and_cancel_revocation_fail_closed()
-> TestResult {
    let lab = TempLab::create("quill-boundary")?;
    let mut ledger = lab.ledger()?;
    let mut spool = lab.spool()?;
    append_objects(
        &mut ledger,
        &[(1, "source_evidence"), (2, "source_evidence")],
        200,
    )?;
    let ids: BTreeSet<ObjectId> = [
        ObjectId::parse("obj:fsearch-001")?,
        ObjectId::parse("obj:fsearch-002")?,
    ]
    .into_iter()
    .collect();
    let proj = Projection::new(&ledger.current().anchor, dig("grant-quill"), ids)?;
    let ok_access = Access {
        projection: &proj,
        check: &|| Ok(()),
    };
    let q = Query {
        family: "source_evidence",
        limit: 8,
        max_postings: 256,
    };

    // Advance into a searchable provisional delta (NOT yet durable).
    let prov = Generation::empty(&ledger, ok_access)?.advance(&ledger, ok_access)?;
    let prov_hits = prov.search(&ledger, ok_access, q)?;
    assert_eq!(prov_hits.visibility, Visibility::Provisional);
    assert_eq!(prov_hits.hits.len(), 2);

    // Seal atomically to obtain a durable root.
    let (sealed, root_v1) =
        prov.seal(&ledger, ok_access, ledger.head_history_root(), &mut spool)?;
    let sealed_hits = sealed.search(&ledger, ok_access, q)?;
    assert_eq!(sealed_hits.visibility, Visibility::Sealed(root_v1));

    // Append batch 2 (updating obj:fsearch-001 to gen 2 => tombstone old posting, add new)
    // and verify searchable provisional delta sees latest revisions without overwriting durable root_v1.
    append_objects(&mut ledger, &[(1, "coverage")], 220)?;
    let prov_v2 = sealed.advance(&ledger, ok_access)?;
    let v2_hits = prov_v2.search(&ledger, ok_access, q)?;
    assert_eq!(v2_hits.visibility, Visibility::Provisional);
    assert_eq!(
        v2_hits.hits.len(),
        1,
        "updated revision changing family must retire prior match"
    );

    // Cancellation during seal drains without activating a new durable root.
    let cancel_access = Access {
        projection: &proj,
        check: &|| Err(Stop::Cancelled),
    };
    assert_eq!(
        prov_v2
            .seal(
                &ledger,
                cancel_access,
                ledger.head_history_root(),
                &mut spool
            )
            .err(),
        Some(Error::Cancelled)
    );

    // Revocation during search fails closed with Error::Unauthorized.
    let revoked_access = Access {
        projection: &proj,
        check: &|| Err(Stop::Revoked),
    };
    assert_eq!(
        prov_v2.search(&ledger, revoked_access, q).err(),
        Some(Error::Unauthorized)
    );

    // Reopening from durable root_v1 proves provisional delta v2 was NOT durable!
    let reopened = Generation::reopen(&ledger, ok_access, root_v1, &spool)?;
    let reopened_hits = reopened.search(&ledger, ok_access, q)?;
    assert_eq!(reopened_hits.visibility, Visibility::Sealed(root_v1));
    assert_eq!(
        reopened_hits.hits.len(),
        2,
        "unsealed provisional delta must not mutate durable sealed root"
    );
    Ok(())
}

#[test]
fn imp_fsearch_gauntlet_001_pinned_oracle_divergence_ledger_and_model_space_isolation() -> TestResult
{
    // Held-out corpus compared against an independent scalar lexical oracle.
    let corpus = vec![
        make_doc(
            "doc:alpha",
            SearchDocKind::Event,
            "CAP-AGENT-QUERY-001",
            false,
            "Driveway perimeter intrusion alert",
            "perimeter intrusion detected near driveway gate sensor",
        ),
        make_doc(
            "doc:beta",
            SearchDocKind::Event,
            "CAP-AGENT-QUERY-001",
            false,
            "Driveway garden motion squirrel",
            "small animal motion near driveway garden fence",
        ),
    ];
    let scope = SearchCapabilityScope {
        granted_capabilities: BTreeSet::from(["CAP-AGENT-QUERY-001".to_owned()]),
        kind_filter: None,
        top_k: 5,
    };

    // Independent exact lexical reference oracle (term overlap count, tie-break by doc_id).
    let query_terms = ["perimeter", "intrusion", "driveway"];
    let mut oracle_scores: BTreeMap<String, usize> = BTreeMap::new();
    for doc in &corpus {
        let lower = format!("{} {}", doc.title, doc.body).to_ascii_lowercase();
        let matches = query_terms.iter().filter(|t| lower.contains(**t)).count();
        if matches > 0 {
            oracle_scores.insert(doc.doc_id.clone(), matches);
        }
    }
    let mut oracle_ranked: Vec<(String, usize)> = oracle_scores.into_iter().collect();
    oracle_ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let oracle_ids: Vec<String> = oracle_ranked.into_iter().map(|(id, _)| id).collect();

    let sub_res = search_hybrid_prefiltered(&corpus, "perimeter intrusion driveway", &scope);
    let sub_ids: Vec<String> = sub_res.hits.iter().map(|h| h.doc_id.clone()).collect();

    // 1. Nominal agreement produces identical same-binary semantic receipt across replays.
    let (d1, r1) = evaluate_gauntlet_case(
        "case:nominal-01",
        "space:trigram-bm25-rrf-v1",
        "space:trigram-bm25-rrf-v1",
        &oracle_ids,
        &sub_ids,
        &[],
    )?;
    let (d2, r2) = evaluate_gauntlet_case(
        "case:nominal-01",
        "space:trigram-bm25-rrf-v1",
        "space:trigram-bm25-rrf-v1",
        &oracle_ids,
        &sub_ids,
        &[],
    )?;
    assert_eq!(d1, DivergenceDisposition::Agree);
    assert_eq!(d1, d2);
    assert_eq!(r1, r2, "same-binary semantic receipt must be deterministic");

    // 2. Silent fallback across distinct model/embedding spaces MUST fail closed.
    let cross_space = evaluate_gauntlet_case(
        "case:cross-space-02",
        "space:trigram-bm25-rrf-v1",
        "space:dense-embed-v2",
        &oracle_ids,
        &sub_ids,
        &[],
    );
    assert_eq!(
        cross_space,
        Err("ERR-MODEL-SPACE-MISMATCH:silent_embedding_space_fallback_forbidden")
    );

    // 3. Unregistered divergence MUST be blocked; ONLY an explicit registry entry classifies it
    //    as an intentional divergence (`IMP-FSEARCH-GAUNTLET-001` failure boundary).
    let diverged_sub = vec!["doc:beta".to_owned(), "doc:alpha".to_owned()];
    let (d_unreg, _) = evaluate_gauntlet_case(
        "case:diverged-03",
        "space:trigram-bm25-rrf-v1",
        "space:trigram-bm25-rrf-v1",
        &oracle_ids,
        &diverged_sub,
        &[],
    )?;
    assert_eq!(
        d_unreg,
        DivergenceDisposition::UnregisteredDivergenceBlocked
    );

    let registry = vec![IntentionalDivergenceEntry {
        case_id: "case:diverged-03".to_owned(),
        oracle_space_id: "space:trigram-bm25-rrf-v1".to_owned(),
        substitute_space_id: "space:trigram-bm25-rrf-v1".to_owned(),
        rationale:
            "Oracle tie-order ignores semantic trigram signal; explicit RRF preference registered"
                .to_owned(),
    }];
    let (d_reg, r_reg) = evaluate_gauntlet_case(
        "case:diverged-03",
        "space:trigram-bm25-rrf-v1",
        "space:trigram-bm25-rrf-v1",
        &oracle_ids,
        &diverged_sub,
        &registry,
    )?;
    assert_eq!(
        d_reg,
        DivergenceDisposition::RegisteredIntentionalDivergence
    );
    assert_ne!(r_reg, r1);
    Ok(())
}
