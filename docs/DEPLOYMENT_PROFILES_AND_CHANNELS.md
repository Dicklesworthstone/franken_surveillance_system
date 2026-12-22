# Deployment Profiles and Release Channels Without Semantic Forks (`DOC-038`)

Franken Surveillance System defines **five placement profiles** and **four release channels** as
strictly distinct dimensions (`DOC-038` / `fss-x4a.5.38`), verified executably by
`scripts/deployment_profiles_channels.py` and `scripts/e2e/doc_038_deployment_profiles_channels.sh`.

## Five Placement Profiles (Zero Semantic Forks)

Profiles vary hardware placement, accelerators, latency/energy budgets, and available components—**never**
evidence custody, authority separation, privacy masks, uncertainty retention, protected worlds, or
root-last publication:

| Profile | Role | Remote Executor | Live Capture / Effects | Typed Unsupported Capabilities |
|---|---|---|---|---|
| `edge-lite` | Standards acquisition, local custody, cheap detector + optional authorized verifier | None | Yes / Yes | `local-heavy-vlm`, `local-dense-3d-reconstruction`, `remote-split-gpu-offload` |
| `edge-gpu` | Local detector/tracker, bounded VLM, local geometry engine | None | Yes / Yes | `remote-split-gpu-offload` |
| `split-gpu` | Local edge custody + trusted pure-Rust remote GPU executor via encrypted ATP immutable objects | Pure-Rust ATP only (`carriesEffectAuthority=false`, pre-egress mask required) | Yes / Yes | `remote-executor-effect-commit` |
| `archive-only` | Restore, scrub, offline search, and read-only reports | None | No / No | `live-sensor-acquisition`, `production-effect-commit`, `ptz-control`, `alert-dispatch` |
| `lab` | Isolated vendor/oracle/fault testing | Sealed loopback only | No / No | `production-credential-access`, `stable-release-authority`, `live-owner-alert-dispatch` |

## Four Release Channels (Distinct From Profiles and Build State)

Release channels are strictly `reference`, `lab`, `canary`, and `stable`, ordered monotonically by
evidence strength:

1. **`reference`** — Policy + pinned Rust qualification (`QL-POLICY-001`, `QL-RUST-001`).
2. **`lab`** — Adds deterministic lab/fault qualification (`QL-LAB-001`).
3. **`canary`** — Adds privacy, agent cognitive control, and Linux native qualification plus rollback plan; **never** weakens privacy or effect rules.
4. **`stable`** — Adds complete native target matrix (`QL-LINUX-001`, `QL-MACOS-001`, `QL-WINDOWS-001`) and aggregate release verification (`QL-RELEASE-001`).

Promotion is root-last, proof-gated, expiry-checked, revocation-checked, anti-rollback enforced, and
reversible only to still-authorized qualified generations.

## Verification Entrypoint

```bash
bash scripts/e2e/doc_038_deployment_profiles_channels.sh --working-tree
```
