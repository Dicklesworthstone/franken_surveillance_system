# ADR-0017 — Three-Tier Semantic Observer Boundary, Remote Cognitive Egress Controls, and Stateful Memory Governance

**Status:** Accepted (owner delegation 2026-12-08; default site posture remains offline LocalOnly)
**Date:** 2026-12-08

## Context

Franken Surveillance System (FSS) enforces a strict pure-Rust, offline-first production core
(`ADR-0005`, `ADR-0010`, `INV-032`, `INV-043`, `INV-044`, `SECURITY.md` §7, `PRIVACY.md` §6). Under
those baseline rules, FSS-owned media codecs, tensor execution, model packages (`.fmpk`), graph
analytics, storage, and orchestration ship exclusively as first-party `#![forbid(unsafe_code)]`
Rust with zero foreign language runtimes, zero dynamic downloads, and zero external inference calls
in the default deployment posture.

Owner deployments increasingly benefit from optional, high-level semantic observation (such as
open-ended scene descriptions, benign-activity triage, or natural-language anomaly verification
over already-redacted frames/clips) powered either by an owner-hosted LAN inference service or by
an explicitly opted-in external HTTPS model API, while keeping acquisition, custody, privacy
masking, local detection, corroboration, durable ledger publication, and effect authority strictly
local and offline-capable.

Without a scoped architectural amendment, operators and coding agents lacked a ratified boundary
distinguishing:

1. **FSS-owned production model runtimes** (which remain unconditionally first-party pure Rust with
   `foreignRuntimePolicy: "laboratory-oracle-only"` in `architecture/model_runtime_registry.json`),
   versus
2. **Optional, operator-provisioned semantic observer endpoints** contacted strictly via a
   first-party pure-Rust HTTP/TLS 1.3 client wire adapter (analogous to outbound notification
   webhooks/relays and encrypted S3 archive targets), whose responses are untrusted external claims
   (`PROV-006` `vendor_claimed`) rather than canonical evidence or derived deterministic model
   receipts.

## Decision

This ADR issues a **scoped amendment** to [`ADR-0002`](ADR-0002-boundary-processes.md) (historical
boundary-process record superseded by `ADR-0005`/`ADR-0010`),
[`ADR-0005`](ADR-0005-pure-rust-production-universe.md),
[`ADR-0010`](ADR-0010-foreign-runtimes-are-lab-oracles.md), `INV-032`, `INV-043`, `INV-044`,
`SECURITY.md` §7, and `PRIVACY.md` §6 strictly for optional semantic observer network endpoints.
`architecture/model_runtime_registry.json` retains `"foreignRuntimePolicy": "laboratory-oracle-only"`
unchanged for all FSS-owned model runtimes: FSS neither ships, links, bundles, downloads, nor
spawns any foreign model runtime, Python interpreter, ONNX Runtime, or vendor SDK in production.

### 1. Three-Tier Semantic Observer Taxonomy

| Tier | Enum / Profile | Transport & Trust Boundary | Provenance Class | Default Posture |
|---|---|---|---|---|
| **Tier 0** | `LocalPureRustFmpk` | In-process first-party pure-Rust execution of immutable, digest-pinned local `.fmpk` packages (`INV-013`, `INV-044`, `INV-045`); zero network egress | `PROV-002` (`derived`) | **Enabled default (`LocalOnly`)** |
| **Tier 1** | `OwnerHostedLanSidecar` | Operator-managed external service on owner LAN/VPN contacted via first-party pure-Rust client; **mandatory TLS 1.3 off-loopback** with explicit CA PEM or leaf SPKI pin trust policy | `PROV-006` (`vendor_claimed`) | Disabled (explicit site opt-in) |
| **Tier 2** | `ExternalCloudApi` | Operator-selected external HTTPS semantic observer API contacted strictly via first-party pure-Rust RFC 8446 TLS 1.3 with explicit trust policy and per-endpoint vaulted credential | `PROV-006` (`vendor_claimed`) | Disabled (explicit site opt-in) |

Both Tier 1 and Tier 2 execute entirely outside the FSS release closure. FSS speaks only a bounded,
hand-written, `#![forbid(unsafe_code)]`, serde-free wire protocol over `asupersync`-owned regions
with explicit `Cx` authority and deadlines (`INV-006`, `INV-059`, `INV-061`).

### 2. Five Hard Locks (Non-Negotiable for Tier 1 and Tier 2)

1. **Explicit Capability Grant (Default Denied):**
   Every site defaults to offline `LocalOnly` posture (Tier 0 only). Tier 1 and Tier 2 egress are
   denied unless explicitly declared in the signed/validated site manifest and authorized by a
   positive, narrow, per-endpoint `Cx` capability projection. Absence of grant is refusal.
2. **Mandatory ON-LAN `PreEgressRedactionReceipt`:**
   Before any image, ROI crop, frame sequence, or metadata summary crosses a Tier 1 or Tier 2 egress
   boundary (audio egress remains unconditionally locked off in v1 under
   `AudioMode::HardOff && !stages.remote_transfer` per `audio_governance`), local ON-LAN privacy
   masking, excluded-zone redaction, and data minimization MUST run
   (`INV-017`, `INV-025`, `INV-072`) and produce a content-addressed `PreEgressRedactionReceipt`
   pinned to the active sensor `MaskBinding` generation. Unmasked egress is refused fail-closed
   (`ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001` discipline) with zero override capability.
3. **Mandatory Stateful Remote Memory Teardown:**
   If a Tier 1 or Tier 2 observer session holds remote conversational, KV-cache, or cross-frame
   memory, FSS MUST execute explicit remote memory teardown/eviction and invalidate the session
   handle immediately upon any of:
   - `StorageEngine` `MaskBinding` generation creation, update, or supersession;
   - camera PTZ pose movement or field-of-view geometry change;
   - OSD/overlay or scene-mask boundary change;
   - expiry or rotation of the `900s` vault credential lease; or
   - policy, manifest, or capability revocation.
   No remote stateful context may span a privacy-mask boundary or revoked lease (`INV-025`). If
   teardown cannot be confirmed, the session is fenced as indeterminate and new egress fails closed
   until explicitly cleared or rotated.
4. **`PROV-006` (`vendor_claimed`) Provenance + Zero-Retention Request Defaults:**
   Every Tier 1 and Tier 2 output is tagged `PROV-006` (`vendor_claimed`), never `PROV-001`
   (`observed`) or `PROV-002` (`derived`), carries explicit non-authority plane locks
   (`may_trigger_effect_directly == false`, `grants_effect_authority == false`, per `INV-002`),
   declares shared failure domains for corroboration accounting (`INV-055`), and is never collapsed
   into canonical evidence or cross-generation local score spaces (`INV-013`, `INV-085`). Outbound
   observer requests MUST default to `disable_log: true` and `cache_enabled: false`.
5. **Mandatory Offline Survivability:**
   Total loss of Tier 1/2 reachability (outage, DNS/TLS refusal, timeout, rate limit, credential
   expiry, or air-gap partition) MUST leave canonical media capture, source custody, ON-LAN privacy
   masking, Tier 0 pure-Rust detection, durable ledger publication, and operator read/doctor paths
   fully operational (`INV-040`). Missing observer verdicts surface explicitly as `KSTATE-006`
   (`not_observable`) / degraded pressure rung—never as evidence of absence (`INV-016`, `INV-056`,
   `INV-100`).

### 3. Capability Option A (Ratified Phase-1 Baseline)

Phase 1 adopts **Capability Option A** using the existing frozen `gen:fss1:capabilities-v4`
registry (`sha256:911d4859853e9e5a03334a870247c03d892335bd090063b0a7943f9da2892f4e`, bound in
`ContractBasis` `gen:fss1:reference-v4`) without breaking any frozen `reference-v4` fixtures:

- `CAP-ADAPTER-AUTH-001` (`RuntimeGrant::AdapterAuth`) — resolve one scoped semantic observer secret
  handle from `fss-vault` (keeping `RuntimeGrant::as_str`/`from_id` strictly 1:1 bijective with
  `registries/CAPABILITIES.md` v4 without introducing a non-injective duplicate enum variant);
- `CAP-ADAPTER-NET-001` (`RuntimeGrant::AdapterNet`) — authorize outbound adapter transport;
- `CAP-MODEL-INFER-001` (`RuntimeGrant::ModelInfer`) — authorize egress rules in `NetworkZone::Model`
  (matching `NetworkZone::Model::permits_grant` in `crates/fss-runtime/src/network_zone.rs`) and
  invoke one pinned remote observer model generation within explicit work, token, byte, and cost
  budgets.

Credentials are isolated in `fss-vault` under the dedicated additive `AdapterFamily::SemanticObserver`
variant (`tag = 10`, following `OperatorSession = 9`), scoped strictly to `(target_id, endpoint)`
with zero credentials in config, argv, logs, prompts, traces, or evidence bundles (`INV-008`).

**Future Additive Upgrade Path (`gen:fss1:capabilities-v5`):** When distinct MCP-exposed semantic
observer effect or remote-session management grants become necessary beyond the three-capability
Phase-1 bundle above, the repository will perform a clean additive capability registry bump to
`gen:fss1:capabilities-v5` (moving `ContractBasis` to `gen:fss1:reference-v5`), pinning the new
freeze digest in `scripts/capability_registry_checker.py` and `crates/fss-core/src/contract_basis.rs`
while keeping `v1`–`v4` permanently tombstoned per `registries/CAPABILITIES.md`.

## Rationale

- **Preserves pure-Rust release closure integrity:** Keeping `foreignRuntimePolicy` locked to
  `laboratory-oracle-only` in `architecture/model_runtime_registry.json` guarantees zero foreign
  dependencies, zero `unsafe`, zero subprocess bridges, and clean deterministic local releases.
- **Treats external cognition with honest epistemology:** Downgrading both owner-hosted sidecars
  and external cloud APIs to `PROV-006` (`vendor_claimed`) reflects reality—FSS cannot prove weight
  immutability, determinism, or absence of silent remote updates outside its own pure-Rust `.fmpk`
  runtime—and blocks remote hallucinations or prompt injection from triggering physical/alert
  effects (`INV-002`, `INV-055`).
- **Prevents privacy-mask bleed across stateful remote sessions:** Coupling mandatory ON-LAN
  `PreEgressRedactionReceipt` generation with deterministic teardown on `MaskBinding`, PTZ, OSD,
  `900s` lease expiry, and policy revocation closes the cross-turn cache/memory leakage gap where
  previously unmasked pixels could linger in remote context after an owner adds a privacy mask.
- **Avoids premature `ContractBasis` churn:** Option A composes already-registered narrow positive
  capabilities (`CAP-ADAPTER-AUTH-001`, `CAP-ADAPTER-NET-001`, `CAP-MODEL-INFER-001`) with
  `NetworkZone::Model` and `AdapterFamily::SemanticObserver` (`tag = 10`), keeping every frozen
  `reference-v4` conformance test intact while leaving an unambiguous path to `capabilities-v5`.

## Consequences

- Default deployments remain 100% offline (`LocalOnly` / Tier 0 `LocalPureRustFmpk`); no external
  network call occurs unless explicitly configured and authorized by the site owner.
- `scripts/foreign_model_runtime_absence.py`, `scripts/lab_oracle_absence.py`, and
  `scripts/dependency_audit.py` remain unchanged and unweakened for the shipping Rust binary
  closure; Tier 1/2 adapters ship exclusively as bounded first-party pure-Rust network clients.
- Every Tier 1/2 request requires an audited ON-LAN `PreEgressRedactionReceipt`, enforces TLS 1.3
  off-loopback, sends `disable_log: true` and `cache_enabled: false` by default, records vaulted
  secret references only (zero plaintext API keys or credentials anywhere in the repository or
  runtime artifacts), and tears down remote session memory on every mask/PTZ/OSD/lease/policy
  transition.
- Tier 1/2 outputs can advise investigation hypotheses and operator triage as `PROV-006`
  (`vendor_claimed`) claims only; they never satisfy `EventState::Corroborated` alone, never
  replace Tier 0 offline survivability, and never hold effect authority (`E1`–`E5`).
- Adding this ADR leaves `gen:fss1:capabilities-v4` (`gen:fss1:reference-v4`) unchanged; any future
  distinct MCP observer grant set requires an explicit `gen:fss1:capabilities-v5` migration.
