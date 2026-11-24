# `SLO-LIVE-001` Live-Proxy Latency Qualification (`fss-x4a.30.58`)

This document specifies the deterministic pure-Rust qualification harness, statistical method, fault-conditioned matrix, and standalone `GATE-020` verifier for **`SLO-LIVE-001`** (`p95 glass-to-glass live-proxy latency ≤ 750 ms on LAN`; measurement surface `qualified camera/codec/profile; excludes vendor-cloud relay unless separately measured`; cost row `COST-PROXY-001`).

## Owning artifacts

- Pure-Rust qualification & `GATE-020` verifier module: [`crates/fss-reference/src/slo_live_001.rs`](../crates/fss-reference/src/slo_live_001.rs) (`#![forbid(unsafe_code)]`, Rust 2024)
- Contract, statistical, and 14-class gate-rejection test suite: [`crates/fss-reference/tests/slo_live_001_qualification_contract.rs`](../crates/fss-reference/tests/slo_live_001_qualification_contract.rs)
- E2E qualification entrypoint: [`scripts/e2e/slo_live_001_qualification.sh`](../scripts/e2e/slo_live_001_qualification.sh)

## Measurement & statistical contract

- **Real pure-Rust pipeline:** exercises `fss_codec_jpeg_encode::encode_jpeg` (`FSS-055`) and `LivePreviewFanoutHub` (`FSS-057`) across 60 nominal trials (20 `NominalCold` + 40 `NominalWarm` across `MjpegProxy` and `AvcRemux`) plus all 11 fault-conditioned and exclusion regimes (`PressureDegradedRung2`, `PressureCriticalRung5`, `SlowConsumerBackpressure`, `PacketLossCoverageGap`, `ClockSkewRegression`, `StaleGenerationFence`, `CooperativeCancellation`, `CrashRestartRecovery`, `AdversarialOversizedFragment`, `AudioProhibitedViolation`, and `VendorCloudRelayExcluded`).
- **Denominator & confidence discipline:** computes exact nearest-rank `p50`/`p95`/`p99`, exact distribution-free binomial 95% upper confidence bound on `p95` (`MIN_NOMINAL_LIVE_TRIALS = 60` so `0.95^60 < 0.05`), and exact Wilson 95% lower confidence bound on delivery success. Nominal failures/timeouts remain in the denominator as `+infinity` and can never be dropped to improve `p95`.
- **14 fail-closed `GATE-020` rejections:** registry/scope drift, digest tamper, expired validity window, closure drift, insufficient/unbounded samples, latency target breach (`p95 > 750 ms` or `p95_ucb_95 > 750 ms`), Wilson floor breach, statistics recomputation divergence, missing/failed fault regimes, leaked subscriber leases, vendor-cloud relay conflation, hardware/global-achieved overclaim, audio/custody semantic regression, and invalid `COST-PROXY-001` vector.

## Registered canonical digest domains

Registered in [`registries/DIGEST_DOMAINS.md`](../registries/DIGEST_DOMAINS.md):

1. `SCHEMA-DOMAIN-SLO-LIVE-001-MANIFEST-001` — `fss.slo_live_001_manifest.v1`
2. `SCHEMA-DOMAIN-GATE-020-SLO-LIVE-001-VERDICT-001` — `fss.gate_020_slo_live_001_verdict.v1`

## Replay

```sh
scripts/e2e/run.sh scripts/e2e/slo_live_001_qualification.sh
```

## Explicit claim boundary (No-Claim)

This qualification certifies pure-Rust live-proxy encoding, root-last fan-out, statistical/gate verification, and fault containment over local loopback/reference workloads (`QualifiedLocalLoopbackReferenceOnly`). It does **not** claim physical LAN camera hardware capture timing (`DOC-048` / hardware-in-loop `GATE-020`) or vendor-cloud relay latency.
