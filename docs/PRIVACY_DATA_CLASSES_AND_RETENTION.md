# Privacy Data Classes, Minimization, and Retention Policy (`DOC-008`)

Privacy is a first-class cross-cutting coordinate on every object, derivative, and view—not a late
UI filter (`DOC-008` / `fss-x4a.5.8`). Executed and verified by `scripts/privacy_data_classes.py`,
`tests/test_doc_008_privacy_data_classes.py`, and `scripts/e2e/doc_008_privacy_data_classes.sh`.

## Canonical v1 Privacy Data-Class Taxonomy

| Class | Name | Scope & Default Controls | Default TTL |
|---|---|---|---|
| `P0` | Operational | Camera health, firmware tuple, queue depth | 365 days |
| `P1` | Environmental | Weather, illumination, anonymous motion heatmaps (no identity reconstruction) | 90 days |
| `P2` | Resident-sensitive | Routines, recognizable people, interiors; local encrypted storage & strict export | 7 days |
| `P3` | Highly sensitive | Audio, faces, license plates, access codes, children's areas; **disabled/minimized by default** | 24 hours (opt-in only) |
| `P4` | Incident evidence | Confirmed/suspected intrusion bundle; explicit legal/operational retention & holds | 180 days (hold-governed) |
| `P5` | Sealed export custody | Approval-gated export bundle with recipient & redaction manifest | 30 days (opt-in only) |

## Non-Negotiable Enforcement Rules

1. **Default Minimization & Hard-Off:** `P3`/`P5`, audio capture, and remote transfer are denied by default unless explicit scoped opt-in grants and pre-egress privacy masks are present.
2. **Monotonic Derivative Propagation:** Derived objects inherit `max(source dataClass)` and all parent legal holds; downgrading requires a verified redaction receipt and zero active legal holds.
3. **Retention & Legal Holds:** Deletion eligibility requires both TTL expiration and zero active legal holds.
4. **Root-Last & Pressure Safety:** Crashes prior to root commit discard staged metadata cleanly; budget exhaustion fails closed without weakening privacy minimization.

## Verification Entrypoint

```bash
bash scripts/e2e/doc_008_privacy_data_classes.sh --working-tree
```
