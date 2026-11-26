# Recorder-of-Record Window Retrieval (`VIT-022`)

- **Bead:** `fss-vit022-recorder-retrieval-5js5o`
- **Plan reference:** `docs/VITTLES_FOOTAGE_PLANE_PLAN.md` §2 (`RecorderOfRecord` / `ArchiveCustodian`), §5.2 (POS-to-video), §7 (Safety invariants)
- **Implementation:**
  - `crates/fss-reference/src/site/recorder_retrieval.rs` (`RecorderWindowRequest`, `admit_recorder_window_request`, `evaluate_site_recorder_retrieval_admission`, `parse_recorder_window_request_json`, `retrieve_recorder_window`, `verify_retrieved_window_custody`, `CustodyTransferReceipt`)
  - `crates/fss-cli/src/site_cmd.rs` (`fss site check-retrieval --manifest <file> --request <file> --leases <file> --keyring <file> --now-unix-ns <u64> [--attestations <file>] --json`)
- **E2E qualification script:** `scripts/e2e/vit_022_recorder_retrieval.sh` (runs both `fss-reference` `vit_022_recorder_retrieval` and canonical CLI binary `fss-cli` `vit_022_recorder_retrieval_cli_e2e_contract`)
- **Digest domains registered in `registries/DIGEST_DOMAINS.md`:**
  - `SCHEMA-DOMAIN-RECORDER-RETRIEVAL-REQUEST-001` (`fss.recorder_retrieval_request.v1`)
  - `SCHEMA-DOMAIN-CUSTODY-TRANSFER-RECEIPT-001` (`fss.custody_transfer_receipt.v1`)
  - `SCHEMA-DOMAIN-RECORDER-RETRIEVAL-AUDIT-001` (`fss.recorder_retrieval_audit.v1`)

## Architectural role

When a restaurant or commercial site already operates an NVR or console as its `RecorderOfRecord`, FSS continuously records only the substream to avoid doubling camera connections or saturating store WAN bandwidth. When a POS exception arrives hours to roughly two days after the fact, `VIT-022` retrieves the bounded past window from the upstream recorder of record and admits it into FSS root-last object custody under the same rights, payment-zone, and provenance rules as live captures.

## Protocol lanes (strictly read-only)

1. **ONVIF Profile G replay (`RetrievalProtocol::OnvifProfileG`):**
   - Drives FSS's existing bounded ONVIF HTTP/SOAP transport (`crate::onvif::http::HttpExchange` + `crate::onvif::wire::recording`) for `GetServices -> GetRecordingInformation -> GetReplayUri`.
   - Compares the requested closed UTC `ReplayWindow` against upstream advertised extrema before requesting a replay URI.
   - Connects strictly to the independently approved literal RTSP `SocketAddr`, sends read-only `PLAY` with `Range: clock=YYYYMMDDTHHMMSSZ-YYYYMMDDTHHMMSSZ`, `Require: onvif-replay`, and `Rate-Control: no`, enforces `ReplayAcceptance` containment (refusing server-widened ranges), and reads bounded interleaved TCP frames.
2. **Documented vendor read-only playback/export (`RetrievalProtocol::VendorPlaybackExport`):**
   - Connects strictly to the pinned literal `SocketAddr` (no DNS, no redirects, no cookies).
   - Queries the pinned catalog path via bounded HTTP `GET`, verifies retention bounds and audio posture, verifies the export path remains within the allowlisted read-only prefix, and fetches the bounded clip via HTTP `GET` with exact `Content-Length` and optional SHA-256 verification.

No PTZ, preset, relay, alarm, trigger, reboot, firmware, config, delete, or PullPoint mutation path exists; `ensure_read_only_http_path` refuses control paths before any socket is opened.

## Pre-I/O gates and custody guarantees

- **Manifest & generation pinning:** Refuses `StaleManifest`, `UnknownSource`, `StaleGeneration`, `OwnerNotAuthorized`, and `PlaintextNotConsented` before any network I/O.
- **FLDT rights (`VIT-010`):** Requires current, Ed25519-verified `FootageRightsVerdictLease` grants for both `collect` and `persist`, and binds `policy_epoch`, `decision_key`, and `BoundRightsEvidence` digests into `CustodyTransferReceipt`. Audio stays hard-off (`INV-008`) unless explicitly requested with a verified `audio` lease.
- **Payment-zone floor (`VIT-011`):** Enforces `verify_source_payment_admission` for any payment-zone camera, covering all six fixed-camera surfaces including `PaymentSurfaceKind::RecorderExport` (refusing missing attestations and `ui_overlay_only`).
- **Honest upstream retention:** Out-of-retention requests and `Removing`/`Removed` upstream recordings return typed `RecorderRetrievalOutcome::NotRetainedUpstream` carrying stated upstream bounds, uncovered UTC intervals, `KnowledgeState::NotObservable`, and `ProvenanceClass::VendorClaimed` — never a silent empty clip.
- **Root-last custody (`fss-object`):** Retrieved bytes are staged and verified (`put_verified`), sealed with a canonical `CustodyTransferReceipt` explicitly naming `custody_origin = CustodyOrigin::RecorderOfRecord` (never FSS-sourced) and `recorder_clock_provenance = ProvenanceClass::VendorClaimed`, and published root-last via `ObjectManifest` (`recorder_window_custody_v1`). Truncation, SHA-256 mismatch, widened RTSP ranges, and HTTP redirects leave zero visible manifests.
- **Idempotency & hygiene:** Exact duplicate requests under the same `idempotency_key` replay without re-contacting the NVR; conflicting requests under the same key fail closed with `IdempotencyConflict`. All routes, tokens, URIs, and media bytes are redacted from `Debug`, `Display`, and JSONL audit outputs.

## Claim boundary (No-Claim)

- **Proven:** Pure-Rust `#![forbid(unsafe_code)]` ONVIF Profile G SOAP + RTSP `Range: clock=...` and vendor read-only HTTP `GET` retrieval, byte-exact custody verification, `NotRetainedUpstream` refusal, `VIT-010`/`VIT-011` gating, idempotency, and fault containment against loopback fixtures (`scripts/e2e/run.sh scripts/e2e/vit_022_recorder_retrieval.sh`).
- **Not claimed:** Qualification against physical customer NVR hardware or TLS/RTSPS transports (handled separately under `VIT-013`, `VIT-014`, and `VIT-016`), nor proof of hole-free upstream recording continuity or calibrated camera exposure timestamps.
