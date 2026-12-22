# Normative DecisionFingerprint Construction, Replay, and Divergence Explanation (`DOC-042`)

A `DecisionFingerprint` binds the exact evidence, world, contract, generation, algorithm, numeric,
and cost basis of a decision—never merely a hash of the final recommendation (`DOC-042` /
`fss-x4a.5.42`). Implemented and verified by `scripts/decision_fingerprint_normative.py`,
`tests/test_doc_042_decision_fingerprint.py`, and `scripts/e2e/doc_042_decision_fingerprint.sh`.

## Sixteen Canonical Domain-Separated Coordinates

1. `requestQueryPlanDigest`
2. `missionObjectiveDigest`
3. `contractBasisDigest`
4. `authorityCapabilityPrivacyRoot`
5. `situationWorldEnvelopeDigest`
6. `evidenceAndCoverageAnchors` (`anchorDigest`, `coverageWitnessDigest`, sorted `evidenceHandles`)
7. `assumptionsAndEpistemicDebt` (canonical sorted set)
8. `policyAndThresholdsDigest`
9. `generations` (`device`, `model`, `calibration`, `config`)
10. `graphWitness` (`projection`, `algorithm`, `tieBreak`, `complexityWitnessDigest`)
11. `numericTolerance` (`maxUlp`, `maxAbsMicro`)
12. `seedAndSchedule` (`seed`, `scheduleId`)
13. `costManifestDigest`
14. `viewAndCompressionReceiptDigest`
15. `affordanceFrontierDigest`
16. `planAndExpectedProofDigest`

## Guarantees

- **Presentation & Transport Equivalence:** `cli`, `mcp`, `api`, `tui`, and `report` projections yield bit-identical `decisionFingerprint` values.
- **16/16 Sensitivity & Redacted Handle Preservation:** Mutating any coordinate changes the digest; redacted fields emit only their authorized field digest without leaking sensitive payloads.
- **Typed Divergence Classification:** Replays classify `MISSING_EVIDENCE`, `INCOMPATIBLE_GENERATION`, `STALE_POLICY`, `UNAVAILABLE_ALGORITHM`, `NUMERIC_TOLERANCE_BREACH`, `CORRUPTED_RECEIPT`, and `ANCHOR_OR_COVERAGE_DRIFT`—never masquerading as nondeterminism.

## Verification Entrypoint

```bash
bash scripts/e2e/doc_042_decision_fingerprint.sh --working-tree
```
