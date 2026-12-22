# Privacy-Mask Preview, Commit, Reprojection, and Coverage Impact (`DOC-009`)

Privacy masks in Franken Surveillance System are immutable calibrated generations enforced
**before** inference, derivation, and egress—never late UI overlays (`DOC-009` / `fss-x4a.5.9`,
backed by pure-Rust `FSS-092` and live CLI contract proof).

## Authoritative Pure-Rust Implementations & Proof Bindings

1. **Uncertainty-Aware Reprojection Authority (`FSS-092`)** — `crates/fss-reference/src/privacy_mask_reprojection.rs` (`#![forbid(unsafe_code)]`, 4,588 LoC):
   - Immutable calibrated mask generations with two-phase `EffectCoordinator` (`FSS-027`) preview vs commit and safe rollback.
   - Conservative uncertainty margins across `BrownConrady` / `KannalaBrandt` edge subdivisions, intrinsics/extrinsics covariance, and 100-trial 3-sigma zero-leak proofs.
   - Fail-closed full-frame redaction on calibration drift, expiry, near-plane collapse, or excessive margin—permitted even under `ResourcePressure::Critical`.
   - Durable `FSSPMR01` snapshots + `AppendOnlyAuditLog` scrubbed through `PrivacyRedactionGate`.
2. **Real CLI Binary Enforcement & Coverage Impact** — `crates/fss-cli/tests/privacy_mask_cli_contract.rs`:
   - `fss-event privacy-mask declare` previews without writing, refuses wrong/stale approval, commits exact approval generation idempotently.
   - Enforces masking before decode (`fss-file decode` JPEG/H.264/H.265 and `fss-event watch`), refuses pre-mask raw extract, binds policy digests into receipts/lineage, and reports masked zones as `not_observable` (`privacy_masked`) in `CoverageWitness` / `fss orient`—never false evidence of absence.

## Verification Entrypoint

```bash
bash scripts/e2e/doc_009_privacy_mask_lifecycle.sh --working-tree
```
