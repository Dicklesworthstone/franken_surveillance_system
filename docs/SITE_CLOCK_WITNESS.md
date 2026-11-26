# Site Clock Witness and UTC Interval Mapping (`VIT-019`)

- **Bead:** `fss-vit019-clock-witness-r6d9t`
- **Plan reference:** `docs/VITTLES_FOOTAGE_PLANE_PLAN.md` §4b ("Time")
- **Implementation:**
  - `crates/fss-reference/src/site/clock.rs` (`ClockCorrelation`, `HostClockSample`, `ClockOffsetInterval`, `UtcInterval`)
  - `crates/fss-reference/src/site/clock_proof.rs` (`LocalNtpExchange`, `LocalNtpClockProof`)
  - `crates/fss-reference/src/site/clock_evidence.rs` (`ClockEvidence`, `SiteClockSession`, `VendorClockClaim`, `ClockDiscontinuityReport`, `SiteClockAdmissionReport`, `evaluate_site_clock_admission`, `parse_vendor_clock_claims`)
  - `crates/fss-reference/src/rtsp/recording_clock.rs` (`RecordingClockIndex`, multi-window UTC selection)
  - `crates/fss-cli/src/native_clock.rs` (`SynchronizedClock`, `ClockIo`)
  - `crates/fss-cli/src/site_cmd.rs` (`fss site check-clock --manifest <file> --probes <file> [--vendor-claims <file>] [--max-uncertainty-ns <u64>] [--source <id> ...] --json`)
- **E2E qualification script:** `scripts/e2e/vit_019_clock_witness.sh` (runs both `fss-reference` `vit_019_clock_witness_e2e` and canonical CLI binary `fss-cli` `vit_019_clock_check_e2e_contract`)
- **Digest domains registered in `registries/DIGEST_DOMAINS.md`:**
  - `SCHEMA-DOMAIN-SITE-CLOCK-EVIDENCE-001` (`fss.site_clock_evidence.v1`)
  - `SCHEMA-DOMAIN-SITE-CLOCK-DISCONTINUITY-001` (`fss.site_clock_discontinuity.v1`)
  - `SCHEMA-DOMAIN-SITE-CLOCK-WITNESS-LEGACY-ANCHOR-001` (`fss.site_clock_witness_legacy_anchor.v1`)
  - `SCHEMA-DOMAIN-SITE-CLOCK-WINDOW-REQ-FP-001` (`fss.site_clock_window_req_fp.v1`)
  - `SCHEMA-DOMAIN-SITE-CLOCK-ADMISSION-001` (`fss.site_clock_admission.v1`)

## Contract

1. **Node-owned UTC witness:** At every probe, session start, periodic heartbeat, and session end, the site node pairs bracketed `CLOCK_REALTIME` and `CLOCK_MONOTONIC` samples with local NTP/chrony offset and uncertainty bounds. Both `SiteProbeReceipt` (`build_probe_clock_evidence`) and multi-segment retained recording windows (`SiteClockSession::map_retained_window`) emit canonical FLDT-shaped `ClockEvidence` records carrying a widened inclusive UTC interval `[earliest_ns, latest_ns]` and stated uncertainty.
2. **Separate, labeled camera/NVR claims:** Unverified camera and NVR timestamps (`VendorClockClaim`) remain tagged `ProvenanceClass::VendorClaimed`. They never tighten or override the node's own witness window. When a camera or NVR claim lies outside the node's widened interval, `evaluate_vendor_clock_claim` surfaces `ClockAlignmentDisposition::VendorClockDisagreement` (`KnowledgeState::Conflicted`) with the exact out-of-window nanosecond offset.
3. **Steps reported and fenced, never absorbed:** Slews within `max_drift_ppb` pass as `HeartbeatOutcome::SlewedWithinPolicy`. A simulated or observed wall-clock step or monotonic regression emits `HeartbeatOutcome::DiscontinuityDetected(ClockDiscontinuityReport)` with `lease_fencing_required = true` and `session_permanently_invalidated = true`, causing every subsequent window projection on that session to fail closed with `ClockCorrelationError::Invalidated`.
4. **Hygiene & freshness:** Stale manifest digests, stale `source_generation`, reversed window coordinates, conflicting idempotency replays, and credential-in-URI / sensitive-data strings all fail closed with redacted diagnostics.

## Claim boundary (No-Claim)

- **Proven:** Pure-Rust `#![forbid(unsafe_code)]` loopback UDP SNTP exchange, bracketed host-clock correlation, FLDT `ClockEvidence` mapping for both probe receipts and multi-segment retained windows, labeled camera/NVR clock disagreement without window narrowing, and permanent discontinuity fencing (`scripts/e2e/run.sh scripts/e2e/vit_019_clock_witness.sh`).
- **Not claimed:** Cryptographically authenticated NTP/NTS/PTP time servers, continuous un-sampled step detection between heartbeats, or camera exposure-time calibration.
