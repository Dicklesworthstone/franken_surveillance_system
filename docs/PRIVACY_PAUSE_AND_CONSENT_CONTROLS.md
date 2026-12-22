# Privacy Pause, Resident/Guest/Child/Bystander Controls, and Consent Inventory (`DOC-011`)

Owner authorization alone does not eliminate privacy obligations to residents, guests, children, or
neighboring properties (`DOC-011` / `fss-x4a.5.11`). Executed and verified by
`scripts/privacy_pause_consent_controls.py`, `tests/test_doc_011_privacy_pause_consent.py`, and
`scripts/e2e/doc_011_privacy_pause_consent.sh`.

## Controls & Safety Guarantees

1. **Visible Sensor & Data Inventory** — Residents and guests inspect sensors, zones, privacy classes, audio hard-off, biometric-off, pause status, and coverage state without leaking raw media or secrets.
2. **P3 Child / Interior Defaults** — `child_interior` sensors default strictly to `P3` disabled (`ERR-CHILD-INTERIOR-P3-DEFAULT-OFF-001` without explicit guardian opt-in).
3. **Bystander / Neighbor Handling** — `neighbor_adjacent` sensors require an early privacy mask digest before capture may be enabled (`ERR-BYSTANDER-EARLY-MASK-REQUIRED-001`).
4. **Bounded Privacy Pause with Honest Coverage Degradation** — Privacy pauses are strictly duration-bounded (`<= 24h`), authorized only for `owner`/`resident`, and emit explicit `continuity=gapped`, `completeness=not_observable`, `certifiesAbsence=false` coverage consequences—never false evidence of absence.
5. **Consent Disclosure & Immediate Revocation** — Resident/guest consent profiles require visible disclosure acknowledgement; revoking a principal immediately bumps `privacy_epoch` and fails closed on subsequent access.

## Verification Entrypoint

```bash
bash scripts/e2e/doc_011_privacy_pause_consent.sh --working-tree
```
