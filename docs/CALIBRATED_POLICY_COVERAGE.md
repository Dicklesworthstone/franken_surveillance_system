# Calibrated presence rejection requires evidence and coverage

The calibrated unknown-presence policy now has generation
`fss.reference_calibrated_unknown_presence_policy.v2`.

A benign structural classification can no longer bypass a fusion hold. The event
is `Rejected` only when all three conditions hold:

1. Admitted calibrated evidence contributed to the fusion result.
2. Effective coverage is `Complete`.
3. The fusion decision explicitly permits `Reject`.

Otherwise a structural rejection becomes `Indeterminate`, with the original
uncertainty reason and an explicit coverage or uncertified-fusion reason. The
normalization runs after every fusion branch and before sealing the decision
fingerprint. Evidence, model receipts, measured likelihoods, supported positive
states and the existing uncalibrated unit interval are preserved.

This fixes the animal-only case where a camera/coverage gap or uncalibrated
observation could leave a rejected presence hypothesis even though fusion had
withheld rejection. It implements the relevant INV-016 floor within the broader
fusion-integration work; it does not establish field threat-detection quality.

Historical v1 event generations remain readable. New decisions use a distinct
policy-generation digest and fingerprint domain; no durable codec migration is
required.

The regression matrix is
`crates/fss-reference/tests/calibrated_policy_coverage_contract.rs`. It covers
complete, gapped and degraded coverage; calibrated, missing and mixed calibration;
fusion hold/escalation branches; contradictory/no detections; preserved positive
events; certified rejection controls; and deterministic replay/fingerprints.

```sh
cargo test --locked --offline -p fss-reference --test calibrated_policy_coverage_contract
cargo test --locked --offline -p fss-reference --lib calibrated_fusion_tests
```
