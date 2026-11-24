# WP-040 Integrated Qualification & Retained Proof Bundle (`WPQ-040`)

This document specifies the integrated qualification harness, root-last retained proof bundle, and honest claim boundary for **`WP-040` (`fss-x4a.10.6`, `WPQ-040`) — UVC/UAC Reference Adapter**.

## Owning artifacts

- Synthesizer & standalone bundle verifier: [`scripts/wp040_integrated_qualification.py`](../scripts/wp040_integrated_qualification.py)
- Unit, tamper, expiry, and fault-mode test suite: [`tests/test_wp040_integrated_qualification.py`](../tests/test_wp040_integrated_qualification.py)
- End-to-end qualification entrypoint: [`scripts/e2e/wp040_integrated_qualification.sh`](../scripts/e2e/wp040_integrated_qualification.sh)

## Traced child contracts (6/6 closed)

| Bead ID | Requirement | Contract Test Suite |
| :--- | :--- | :--- |
| `fss-x4a.10.1` | UVC device enumeration & serial-hash privacy (`FSS-038`) | [`fss_038_uvc_enumeration.rs`](../crates/fss-reference/tests/fss_038_uvc_enumeration.rs) |
| `fss-x4a.10.2` | UVC mode negotiation without silent fallback (`FSS-039`) | [`fss_039_uvc_mode_negotiation.rs`](../crates/fss-reference/tests/fss_039_uvc_mode_negotiation.rs) |
| `fss-x4a.10.3` | UVC capture session lifecycle & source custody (`FSS-040`) | [`fss_040_uvc_capture_session_lifecycle.rs`](../crates/fss-reference/tests/fss_040_uvc_capture_session_lifecycle.rs) |
| `fss-x4a.10.4` | Audio-disabled UVC zero-artifact proof (`FSS-041`) | [`fss_041_uvc_audio_disabled_zero_artifacts.rs`](../crates/fss-reference/tests/fss_041_uvc_audio_disabled_zero_artifacts.rs) |
| `fss-x4a.10.5` | UVC unplug/replug soak & generation continuity (`FSS-042`) | [`fss_042_uvc_unplug_replug_soak.rs`](../crates/fss-reference/tests/fss_042_uvc_unplug_replug_soak.rs) |
| `fss-x4a.5.10` | Audio opt-in & hard-off governance (`DOC-010`) | [`doc_010_audio_opt_in_and_hard_off.rs`](../crates/fss-core/tests/doc_010_audio_opt_in_and_hard_off.rs) |

## Governing invariants & live checks

- Invariants: `INV-003`, `INV-005`, `INV-008`, `INV-016`, `INV-024`.
- Formal Lean 4 proofs hashed into bundle: `FORMAL-004` (`Formal004StaleLeaseFence.lean`) and `FORMAL-008` (`Formal008CancellationNoUncommittedPublish.lean`).
- Registered audio-governance digest domains: `SCHEMA-DOMAIN-AUDIO-GOVERNANCE-{POLICY,RECEIPT,AUDIT}-001`, `SCHEMA-DOMAIN-AUDIO-ZERO-ARTIFACT-PROOF-001`.
- Live subprocess gates: `scripts/architecture_registry_consistency.py`, `scripts/device_adapter_checker.py`, `scripts/lab_oracle_absence.py`.
- All 9 fail-closed fault modes verified: `dirty_closure`, `stale_child_receipt`, `cancellation_drain_leak`, `stale_generation_fence`, `audio_leak_injected`, `unclassified_unknown`, `resource_pressure`, `cancel`, `corrupt_receipt`.

## Replay

```sh
scripts/e2e/run.sh scripts/e2e/wp040_integrated_qualification.sh
```

## Explicit claim boundary (No-Claim)

This bundle proves deterministic pure-Rust UVC/UAC acquisition, mode negotiation, generation fencing, unplug/replug coverage-gap honesty, audio hard-off governance, and root-last proof integrity for `TEST-UVC-001` and `QL-ADAPTER-001`. It does **not** claim physical USB camera capture soak on live host hardware (owned by `DOC-048` / Insta360 Link and `GATE-020`) or electrical microphone disconnect measurements.
