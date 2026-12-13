# Deep dive: `frankensearch` and Quill as progressive, immutable, explainable evidence retrieval

**Document class:** normative source-to-design audit
**FSS integration gate:** `INT-FSEARCH-001`
The local reference supports [exact metadata search](#18-running-the-fss-169-reference)
and [scoped absence review](#19-reviewing-an-empty-result-with-fss-170).
The external search adapter remains unqualified.
**Audit basis:** current search architecture and Quill comprehensive plan inspected 2026-08-31

## 1. The useful abstraction

The shallow import would be “add vector search.” The deep import is a progressive decision process over immutable generations:

```text
cheap exact/lexical candidates
-> fast semantic candidates
-> graph/temporal expansion
-> expensive reranking or multimodal verification
-> evidence shaping under budget
```

Every stage can return a useful bounded result, names the same authority anchor, and explains what it did. Search is cognition over canonical evidence; it never becomes source truth.

## 2. Immutable generation per request

A query pins one `SearchGeneration` containing:

- consumed `EvidenceDeltaBatch` high-water mark;
- document/event/track schema epoch;
- analyzer and chunking policy;
- lexical segment roots;
- embedding model and quantization identities;
- ANN structure generation;
- redaction/authorization projection;
- exact-document and known-gap counts;
- activation/continuity certificate.

Activation is build -> verify -> continuity check -> publish root -> retire prior generation. A request cannot see half of two generations. “Latest” is resolved to an explicit generation before execution.

## 3. Searchable delta, durable seal

Quill’s separation of immediate visibility from durable sealing maps well to live events. New authority deltas enter a bounded searchable in-memory delta. Sealing creates an immutable segment, writes checksums and indexes, and publishes a new root. Commit is durability/publication; it is not the first moment data can be queried.

FSS constraints:

- delta visibility still names its exact authority high-water mark;
- bounded memory and backpressure prevent unbounded watch-mode growth;
- restart replays canonical deltas; the delta is not the source of truth;
- sealed and delta results share one deterministic ranking/tie-break contract;
- a query receipt declares whether results included an unsealed delta.

## 4. Merge = concatenate for time-partitioned evidence

Quill’s absolute-ID/docid-range insight suggests an FSS event-segment design. Sealed segments own disjoint ordered ranges of stable event/document ordinals. Posting blocks use absolute or range-base identities and self-delimiting encoding. Ordinary merge can concatenate compatible blocks without decoding/re-encoding every posting. Tombstone-dense compaction is a separate operation with a new generation.

For FSS this is especially attractive because evidence arrives in ordered time/generation batches. Segment metadata includes time range, authority high-water mark, privacy projection, and model/analyzer identity. Concatenation is permitted only when ranges and identities are disjoint and ordering is canonical.

## 5. Columnar ingest and schema-specialized front ends

FSS does not need a general web-search schema. It has a narrow set of repeated fields:

- event/track/device IDs;
- time intervals and zones;
- event kinds, state, severity, observability, and uncertainty;
- camera, model, policy, calibration, and adapter generations;
- object/action labels and OCR/transcript text where authorized;
- evidence provenance and contradiction summaries;
- operator notes and policy memories.

A schema-specialized ingest path tokenizes/normalizes into flat columns, assigns stable term IDs, and radix/sort-partitions postings rather than routing every value through generic dynamic maps. Safe nightly `std::simd` kernels may accelerate byte classification only after scalar parity and workload profiling.

## 6. Progressive FSS query ladder

The default ladder is:

1. exact typed filters, IDs, time ranges, device/zone, and state;
2. lexical BM25 over canonical text and registered fields;
3. temporal and graph expansion from high-confidence seeds;
4. fast local embedding retrieval;
5. structured fusion from relevance, urgency, freshness, confidence, provenance, novelty, and actionability;
6. optional quality embedding/cross-encoder/multimodal rerank;
7. evidence, explanation, and continuation shaping to byte/token budget.

Each stage records candidate count, pruning, score components, generation, stop reason, and cost. A later stage may reorder but cannot erase provenance or silently expand authority.

## 7. Model-space identity is non-negotiable

Embedding dimension is insufficient identity. An embedding space binds:

```text
weights digest
model architecture and revision
tokenizer/image preprocess
dtype and quantization
normalization and pooling
output dimension and metric
runtime/kernel generation
```

Vectors from different spaces are never mixed in one ANN index or compared directly. Activation of a new space requires complete backfill or a dual-generation query whose fusion happens at rank/evidence level, not vector arithmetic.

## 8. Top-k, tie-break, and score ledgers

Search results use a registered total order:

```text
primary score descending
then evidence class / exactness
then event-time policy
then stable external identity
```

NaNs and invalid scores fail closed. The score ledger records raw source scores, normalization, fusion, boosts, penalties, model/graph generations, and tie-break decisions. Deterministic replay recomputes the same order from the ledger.

## 9. Absence claims require coverage certificates

Top-k retrieval and “no relevant result exists” are different. An absence response must state:

- authorized corpus/domain;
- pinned generation/high-water mark;
- exact and approximate stages consulted;
- known unindexed or quarantined records;
- analyzer/model availability;
- recall certificate or `uncertified` status;
- time/zone/sensor coverage limitations.

Search cannot turn incomplete indexing into confidence that nothing happened.

## 10. Derived-index doctrine and rebuild

Lexical, vector, ANN, snippets, and ranking caches are derived. The ledger/object graph retains enough canonical material to rebuild them deterministically. Rebuild:

1. pins an authority root;
2. streams canonical records without whole-corpus materialization;
3. builds segments and vector artifacts in staging;
4. verifies counts, hashes, query fixtures, and continuity;
5. publishes one generation root;
6. leaves the prior generation available until readers drain.

A damaged index produces degraded retrieval, not corrupted event truth.

## 11. Pinned oracles and differential gauntlets

FSS adopts Quill’s conformance discipline. A replacement engine remains behind a feature/adapter seam while a pinned incumbent or simple reference acts as oracle. The gauntlet includes:

- query parsing and typed-filter semantics;
- analyzer/token/span parity;
- rank-conformance classes and intentional-divergence register;
- exact score/tie fixtures where the contract requires them;
- malformed/corrupt segment behavior;
- delta/sealed/full-rebuild equivalence;
- crash publication and rollback;
- quality metrics on held-out event queries;
- same-binary performance with A/A null controls;
- no tuning on the held-out conformance corpus.

A source file named `bm25` is not evidence of lexical compatibility.

## 12. Event attention is retrieval, not effect authority

Attention ranking may combine:

- event severity and urgency;
- unresolved effect/alert indeterminacy;
- novelty and contradiction;
- sensor/coverage degradation;
- causal proximity and graph centrality;
- operator/agent task context;
- expected information gain;
- age and deadline.

It chooses what to inspect next. It cannot suppress a mandatory alert, weaken privacy, or authorize an effect. Missing graph/embedding features degrade to the deterministic baseline.

## 13. FSS semantic owners

| Imported mechanism | FSS owner | Replacement prohibition |
|---|---|---|
| Immutable lexical/vector generations | `fss-search` | No mutable cross-generation reader |
| Searchable delta + durable seal | `fss-search` | No unbounded in-memory truth store |
| Quill-style segments | `fss-lexical` | No generic dependency before gauntlet |
| Embedding-space registry | `fss-model-registry`, `fss-vector` | No dimension-only compatibility |
| Progressive fusion | `fss-retrieval` | No opaque single score without ledger |
| Coverage/absence certificate | `fss-retrieval` | No cache-miss absence claim |
| Differential gauntlet | `fss-search-gauntlet` | No default flip on benchmark alone |

## 14. Superficial imitations that would fail

1. Updating one mutable index while readers query it.
2. Mixing vectors because dimensions match.
3. Treating semantic search as canonical event storage.
4. Requiring the highest-quality model before returning any result.
5. Reporting a fused score without source components and tie-break.
6. Merging segments by full decode/re-encode when the workload permits ordered concatenation.
7. Storing large media or generic document stores already owned by the evidence layer.
8. Saying “nothing found” when a model/index is missing or stale.
9. Benchmarking only queries the replacement was tuned on.
10. Using Tantivy/another engine in production merely because it is the oracle.

## 15. Admission evidence for `INT-FSEARCH-001`

1. Immutable generation activation, continuity validation, rollback, and old-reader draining.
2. Delta/sealed/rebuilt query equivalence at the same authority anchor.
3. Deterministic top-k and full score-ledger replay, including ties and NaNs.
4. Exact source/evidence-span reconstruction.
5. Authorization filtering before candidate generation and noninterference tests for counts/absence.
6. Known-gap and absence certificates fail closed.
7. Embedding-space mismatch rejection and complete backfill/dual-query activation tests.
8. Segment corruption, truncation, checksum, tombstone, and crash matrix.
9. Differential oracle corpus with every divergence classified and reproducer retained.
10. Held-out event-query nDCG/MRR/Recall plus task-level agent usefulness.
11. Same-binary indexing/query benchmarks with raw distributions, memory, energy, and A/A controls.
12. Search remains useful without semantic models and declares degradation explicitly.

## 16. Deliberately rejected imports

- A dependency-heavy general search stack as permanent architecture.
- ANN as the default answer to small exact collections.
- A mutable “universal” embedding space.
- Search-driven deletion without canonical graph closure.
- Centrality/novelty as alert authorization.
- Runtime model downloads.

## 17. Resulting architectural leap

FSS retrieval becomes a bounded, resumable investigation engine. It can answer quickly, refine when worthwhile, explain every rank change, cite exact evidence, and say honestly when it cannot certify absence—all while the authoritative history remains independent and rebuildable.

## 18. Running the FSS-169 reference

`fss-search` implements the first exact filter for `PUB-SEARCH-001`. Run
`python3 scripts/e2e/fss_169_quill.py` to compare it with a direct scan of
the canonical object map. The runner emits reproducible JSONL. The full local
reference lane also runs the crate tests. This is a first-party reference.
The sibling import, progressive ranking, BM25, ANN, compaction, field deployment
and INT-FSEARCH-001 remain unqualified.

1. Resolve an exact object allowlist and a grant for ledger-anchor and revision
   metadata. Bind them with `Projection::new`. Pass a current revocation and
   cancellation check in `Access` on **every** call. Use a dedicated local spool
   whose owner permits this projection and a ledger with a current store pin.
2. Call `Generation::empty` and then `advance` per complete committed batch.
   The returned snapshot is searchable immediately. Keep prior readers pinned.
   Repeating a call from the same snapshot cannot duplicate a revision.
3. `search` matches one exact case-sensitive UTF-8 family on the latest permitted
   revision of each object. Effect records are excluded before indexing.
   Results order by descending interval start then ascending canonical object ID.
   The answer includes the input commitment, full high-water mark, local visibility,
   head comparison, truncation, and authorized posting and directory work.
   An empty answer alone is uncertified. No ranking, payload read or effect follows.
4. Pass the observed ledger history root to `seal`. Keep the returned root handle
   independently of the spool. A sealed prefix may lag the head. Only activate the
   returned generation after the owner accepts the handle. Retire old readers by
   dropping their snapshots. Retention decisions remain with the spool owner.
5. Restart with `StagingSpool::open_with_verified_recovery` and `Generation::reopen`.
   The reference replays the exact prefix and compares every byte with verified
   children. It never selects the newest directory entry. Advance again for a lost
   provisional suffix. On cancellation or revocation keep the old pin and reauthorize.
   Reconcile pending appends with the ledger. Reopen indeterminate writes before retry.
   Quarantine damaged, forked or incompatible derived data and rebuild from genesis.
   The ledger remains unchanged.

**Compatibility and cost.** V1 uses the core canonical binary encoder. The
`fss.search.family.latest.v1` identity binds lineage, epoch, grant digest and
sorted object IDs. The FSS-107 search pin binds the remaining policy, privacy,
schema and analyzer generations. A `fss.search.block.v1` contains its prior
watermark, batch digest, half-open projection-absolute ordinal range, records
(family, object ID, revision, interval, payload digest), and sorted absolute
posting column. Empty ranges preserve continuity. Superseded ordinals stay
allocated. The `fss.search.root.v1` record contains the canonical watermark and
one SHA-256 child handle per sequence. Concatenation appends handles and shares
old blocks. Recovery checks all range and posting bytes against the scalar
projection. There is no in-place migration. Rebuild on format or grant changes.

The reference bounds one grant to 4,096 IDs, one page to 1 MiB and 1,024 visible
revisions, one delta to 32 batches and one generation to 256 batches or 65,536
revisions. Seal on `SealRequired`. A hard generation limit needs a narrower input
or a different qualified implementation. A family is 1–128 bytes. A query admits
1–65,536 postings and returns at most 256 hits. Over-budget matching fails without
partial answers. For B blocks, N maximum records per block, P matching postings
and A authorized objects, lookup costs O(B log(N+1) + P log(A+1) + A log(A+1))
and O(A) scratch. Ingest sorts one block and copies the bounded latest map and
block references. Seal rechecks every child and writes only new blocks and the
root. Restart costs a full prefix replay. These are bounds for the exact stage
of COST-SEARCH-001. They do not qualify the progressive service or its SLO.

## 19. Reviewing an empty result with FSS-170

Use `Generation::review` for an exact metadata question. For example, a search
for family `coverage` can establish that none of three named authorized keys has
a matching latest revision in this ledger. A fourth key outside that scope may
match. A person or event outside sensor coverage remains unobservable.

The ordinary answer remains unchanged. Its `coverage_predicate()` gives the
coverage issuer the exact predicate to attest. The issuer must have authority
over the complete requested domain. Supply `CoverageInput::Restricted` if the
domain was filtered, even when the excluded set appears empty. With no evidence,
use `Missing`. Both produce explicit uncertainty on an empty lookup.

For `Attested`, the caller must resolve the approved digest independently of the
presented witness. The core `CoverageWitness` must cover precisely the sorted
object IDs of this grant at the exact anchor. Both generations must equal the
nonzero commit sequence. The predicate binds the history root, schema, privacy,
authorization, analyzer and query through the watermark and query digests.
Gaps, exclusions, stopped evaluation, partial results and mismatches cannot
yield certificates. Reacquire evidence when any input changes.

Only a current sealed prefix qualifies. The reviewer checks the verified
manifest and every child, then reads each permitted object directly from the
canonical map. Any disagreement quarantines the result. The proof covers the
exact family stage. It uses no approximate retrieval, model, time-range,
zone or physical sensor inference. The additional cost is one verified read
per block plus the root and up to 4,096 authorized map probes, bounded by the
caller's spool and key budgets. Closure damage requires recovery or rebuild.

Keep the answer, local root, approved witness and certificate digest together.
Verify a retained digest by rerunning the review under fresh authority and
comparing the newly issued commitment. V1 binds the ordered fields in
`SCHEMA-DOMAIN-SEARCH-ABSENCE-001`. This adds a decision to the reader without
changing the segment format. Older empty answers stay uncertified.
The FSS-169 proof command also exercises this path and its refusal cases.
