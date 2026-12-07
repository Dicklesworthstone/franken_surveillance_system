# Dependency & Toolchain Upgrade Log

- **Date:** 2026-12-07
- **Repository:** `/data/projects/franken_surveillance_system`
- **Base merge commit:** `1f2315c17` (best-of-both-worlds merge of local WIP `6ca1220df` and `origin/main` `7dc83ea96`)
- **Methodology:** `/library-updater` — one direct dependency upgraded at a time, breaking-change research before updating, verified incrementally via `rch` remote Cargo compilation/tests, offline `build.rs` SHA-256 audit, and `cargo audit --no-fetch`.

---

## 1. Rust Toolchain Upgrade

| Field | Before | After |
|---|---|---|
| `channel` (`rust-toolchain.toml`) | `nightly-2026-08-31` | `nightly-2026-12-07` |
| `rustc` release | `1.100.0-nightly (908501772 2026-08-30)` | `1.102.0-nightly (d25cb0721 2026-12-06)` |
| Full commit hash | `908501772...` | `d25cb07212941b71917f49611ea55e2472ac2f40` |
| LLVM version | — | `23.1.7` |
| Components installed | `rustfmt`, `clippy`, `rust-src` | `rustfmt`, `clippy`, `rust-src` (local + RCH workers `vmi1264463`, `hz4`, `vmi1152480`, `vmi1156319`, `vmi1149989`, `vmi1153651`, `vmi1227854`) |
| Workspace MSRV (`Cargo.toml`) | `1.100` | `1.100` (unchanged; satisfied by `1.102.0-nightly`) |

### Files Updated for Toolchain Pin
- `rust-toolchain.toml`
- `architecture/local_qualification.toml` (`channel`, `rustc_release`, `rustc_commit_hash`, `rustc_commit_date`)
- 20 active shell scripts and GitHub workflow files (`.github/workflows/{onnx-import,reference-rust,rtsp-capture-regression,rtsp-capture-smoke,rtsp-control-regression}.yml` and 15 `scripts/**/*.sh` files — 71 occurrences of `nightly-2026-08-31` → `nightly-2026-12-07`). Historical proof records (`architecture/dep_records/*-2026-11-23.json`) were preserved untouched.

### Compiler/Lint Fixes Uncovered on `nightly-2026-12-07`
- `crates/fss-core/src/contract_basis.rs`: removed unreachable duplicate `(Some(expected_nightly), None)` match arm caught by `rustc 1.102.0-nightly`.
- 11 `experiments/*/Cargo.toml` manifests: removed duplicate `[lints.rust]` blocks introduced by git auto-merge (dropped `unsafe_prohibition_checker.py` errors from 13 to 2 pre-existing errors in `standalone/fss-graph-integer/Cargo.toml`).
- Note: `nightly-2026-12-07` emits 3 new `cargo::unused_workspace_package_fields` warnings for `workspace.package.{homepage,keywords,categories}` in root `Cargo.toml` (kept untouched to avoid unrelated manifest churn).

### Pre-existing Uncompiled `origin/main` Bugs Fixed During Verification
Four uncompiled source/test errors on `origin/main` (from commits whose messages explicitly recorded unexecuted native builds due to host SIGKILL during `asupersync` compilation) were minimally fixed:
1. `crates/fss-daemon/src/event_review_cli/context.rs` (fixed in `1f2315c17`): mapped `BudgetVector::builder().build()` error because `DaemonError` does not implement `From<BudgetError>`.
2. `crates/fss-cli/src/bin/fss-file/localize.rs:4` (from `fe5c9a0d0`): added `#[path = "localize/native.rs"]` on `mod native;` inside `#[path]`-loaded module.
3. `crates/fss-daemon/src/storage/event_review/tests.rs:18` (from `da50f0dd6`): changed `use fss_reference::policy::{...}` (private module) to `use fss_reference::{ReferencePolicyAction, policy_decision_path}`.
4. `crates/fss-daemon/src/storage/live_evidence/tests/forward_reference.rs:7`: imported `fss_projection_store::CanonicalBatchSource` trait for `oracle.read_batches_range(...)`.

---

## 2. Rust Workspace Direct Dependencies (Upgraded One at a Time)

The 27-crate workspace has 4 direct external crates (`DEP-CLASS-F1` / `DEP-CLASS-F3` closed universe):

| Order | Crate | Class | Before | After | Breaking Changes / Research Notes | Incremental Verification | Status |
|---:|---|---|---|---|---|---|---|
| — | `chacha20poly1305` | F3 | `=0.11.0` | `=0.11.0` | Already latest stable on crates.io (`0.11.0`). | Covered by `fss-pack`/`fss-vault` tests | Up to date |
| 1 | `zeroize` | F3 | `=1.9.1` | `=1.9.2` | Added `zeroize_bytes` helper and `asm!` optimization barrier on slice `Zeroize`; no breaking changes. Updated `crates/fss-{vault,pack,reference}/Cargo.toml`. | `cargo test -p fss-vault -p fss-pack --lib`: `fss-pack` **24/24**, `fss-vault` **11/11** passed | Upgraded |
| 2 | `nix` | F3 | `0.31.3` (locked `0.31.4`) | `0.32.0` | `sys::event` mask deprecations and soundness tightening; `fss-cli` only uses `getifaddrs`, `O_NOFOLLOW`, `fcntl`, `read`/`write`/`pipe` (unaffected). Note: `nix 0.31.4` remains in `Cargo.lock` because `asupersync 0.7.0` pins `0.31.x`. Updated `crates/fss-cli/Cargo.toml`. | `cargo check -p fss-cli --lib`: **0 errors, 0 warnings** across all 27 library crates | Upgraded |
| 3 | `asupersync` | F1 | `=0.5.0` | `=0.7.0` | Reviewed `/data/projects/asupersync/CHANGELOG.md`: zero removed public items; `QuicFrame` `#[non_exhaustive]`, `ChildRegion<Caps = cap::All>`, +1 field on `Http2ListenerStatsSnapshot` and `ManagedSupervisorReport`, `SignalMaskGuard` `!Send/!Sync`, 9 types `!UnwindSafe`. Addresses `RUSTSEC-2026-0459`, `RUSTSEC-2026-0486`, `RUSTSEC-2026-0386`. Updated `crates/fss-{runtime,ipc,reference,daemon,cli}/Cargo.toml`. | `cargo check --workspace --lib --bins`: **0 errors** across all 27 libs & 49 bins (after fixing `localize.rs:4`). Live test & binary results below. | Upgraded |
| 4 | `pin-project-lite` *(transitive)* | F1 closure | `0.2.18` *(YANKED)* | `0.2.19` | Flagged by `cargo audit --no-fetch` as yanked (`0.2.18`). Updated via `cargo update -p pin-project-lite`. | `cargo audit --no-fetch`: **0 vulnerabilities, 0 yanked warnings** | Upgraded |

### Complete `Cargo.lock` Package Delta (vs `1f2315c17`)
- `asupersync`: `0.5.0` → `0.7.0`
- `franken-decision`: `0.5.0` → `0.7.0`
- `franken-evidence`: `0.5.0` → `0.7.0`
- `franken-kernel`: `0.5.0` → `0.7.0`
- `nix`: `[0.31.4]` → `[0.31.4, 0.32.0]` (`0.31.4` via `asupersync 0.7.0`; `0.32.0` via `fss-cli`)
- `pin-project-lite`: `0.2.18` (yanked) → `0.2.19`
- `portable-atomic`: *(added)* `1.15.0` (`Apache-2.0 OR MIT`, direct dep of `asupersync 0.7.0`)
- `sysinfo`: `0.39.6` → `0.40.5`
- `zeroize`: `1.9.1` → `1.9.2`

### Dependency Allowlist & Offline `build.rs` Audit (`ADR-0015`)
- Audited `portable-atomic@1.15.0/build.rs` (`sha256:9d0b1e071715580497aadb918d4b3b124ee366ba66f15ac05a3d8045f0bc2cf0`, 37,487 bytes): zero network I/O, zero `Command::new` subprocesses — pure `env::var` and rustc target cfg checks. Added `"portable-atomic"` to `[asupersync_closure].crates` and `audited_custom_build` in `architecture/dependency_allowlist.toml`.
- Audited `asupersync@0.7.0/build.rs` (`sha256:4bb91fb3fcc0c483cc733ecd1e5696ca71ee1a13f22f33508520532a1cfc26a9`, 6,769 bytes): zero network I/O — executes only local `rustc` stdin `try_trait_v2` probe and local `git rev-parse`/`git status`. Updated `[asupersync_closure.audited_offline_build_scripts]` pin from `asupersync@0.5.0` to `asupersync@0.7.0`.
- Updated `BASELINE_ALLOWLIST_FREEZE_DIGEST` in `scripts/dependency_authority.py` from `sha256:f19433a032c6c74807f38526a801bd0a49ff0357b261361e3e521f1e8aa56ea7` to `sha256:48de101406ff4079293f4e16673b8f4a774b12738e88d0fcd5f69433e2776a9b`.

---

## 3. Security & Policy Verification

| Check | Result |
|---|---|
| `cargo audit --no-fetch` | **PASS** — 0 vulnerabilities, 0 yanked warnings (206 crates scanned against 1,338 advisories) |
| `python3 scripts/dependency_registry_checker.py` | **PASS** — 6 classes verified; pending owner decisions: none |
| `python3 scripts/dependency_closure_scanner.py` | **PASS** — 196 packages (27 workspace, 169 external), 0 errors, 0 warnings |
| `python3 scripts/dependency_constitution_checker.py` | **PASS** — 5 classes verified, 0 errors |
| `python3 -m unittest tests/test_dependency_registry_checker.py` | **PASS** — 90/90 tests OK (108.58s) |
| `python3 scripts/lab_oracle_absence.py` | **PASS** |
| `python3 scripts/foreign_model_runtime_absence.py` | **PASS** — 26/26 negative controls fired, 0 violations |
| `python3 scripts/dependency_dag_checker.py` | **PASS** — 0 errors, 0 warnings (1,904 beads, 7,909 edges, 0 `blocks` cycles; 27 crates, 0 cycles) |
| `python3 scripts/unsafe_prohibition_checker.py` | **2 pre-existing errors** (both in `standalone/fss-graph-integer/Cargo.toml` from PR #2; all 1,384 workspace targets / 4,561 `.rs` files pass) |
| `python3 scripts/schema_validate.py` | **4 pre-existing `origin/main` errors** (`fss.daemon.detector_calibration.v1` and `fss.hydration.native_h3_receipt.v1/v2/v3` duplicated across `SCHEMAS.md` and `DIGEST_DOMAINS.md`) |

*Note:* `cargo audit` used `--no-fetch` because the shared local advisory DB had a pre-existing `.git/packed-refs.lock` file; the lock file was left untouched.

---

## 4. Test & Build Summary (`nightly-2026-12-07` + `asupersync 0.7.0`)

- **Full workspace check (`cargo check --workspace --lib --bins` via `rch` on `vmi1264463`):** **EXIT 0** (0 errors across 27 libraries & 49 binary targets; 34 warning lines: 3 manifest, 18 `fss-reference`, 1 `fss-ipc`, 8 `fss-daemon`).
- **7 live binaries built (`cargo build` via `rch` on `hz4`, 6m10s, exit 0) & executed locally:** `fss` (372 MiB dev), `fss-daemon` (284 MiB), `fss-dashboard` (266 MiB), `fss-event` (333 MiB), `fss-file` (278 MiB), `fss-infer` (278 MiB), `fss-mcp` (375 MiB).
- **Rust tests executed across 16 crates (`1,055 passed / 33 failed / 0 ignored`):**
  - `fss-codec-h264 --lib`: 95/95 passed (0.62s)
  - `fss-codec-h265 --lib`: 49/49 passed (0.22s)
  - `fss-codec-mjpeg --lib`: 4/4 passed (0.00s)
  - `fss-container --lib`: 179/179 passed (0.50s)
  - `fss-fusion --lib`: 49/49 passed (1.04s)
  - `fss-graph-algorithms --lib`: 47/47 passed (0.40s)
  - `fss-ipc --tests`: 38/38 passed (0.31s across 8 integration targets; 0 lib tests)
  - `fss-ledger --lib`: 37/37 passed (1.47s)
  - `fss-model-ir --lib`: 50/50 passed (0.56s)
  - `fss-pack --lib`: 24/24 passed
  - `fss-projection-store --lib`: 7/7 passed (0.05s)
  - `fss-runtime --lib`: 27/27 passed (0.06s)
  - `fss-tutk --lib`: 44/44 passed (0.06s)
  - `fss-tuya --lib`: 3/3 passed (0.01s)
  - `fss-vault --lib`: 11/11 passed
  - `fss-daemon --lib`: **391 passed, 33 failed** (29.12s) — **0 `asupersync 0.7.0` failures**; 32 failures are pre-existing from unexecuted `origin/main` commits (`12x` vault `secret_id` format, `6x` `hevc_network` failure-domain label, `5x` `event_review` `EvidenceRelationMismatch`, `3x` `manifest_reload`, `4x` `supervisor_privacy`, `1x` `notification_view` shutdown violation, `1x` `Combiner(Cancelled)`), plus `1x` `event_review::rejection_is_atomic` hitting `Contract(SensorIntegrityRisk)` from local `HEAD`'s stricter `TamperLike` fail-closed invariant.

---

## 5. Companion `website/package.json` Inventory (Deferred / Documented)

Checked with `npm outdated` inside `website/` (contains 17 GiB of rendered Blender exhibits; left untouched to avoid destabilizing the showcase site without dedicated Playwright verification):

| Package | Current | Latest Stable | Disposition |
|---|---:|---:|---|
| `@fontsource-variable/inter` | `5.3.0` | `5.3.1` | Deferred patch bump |
| `@fontsource-variable/jetbrains-mono` | `5.3.0` | `5.3.1` | Deferred patch bump |
| `@fontsource-variable/space-grotesk` | `5.3.0` | `5.3.1` | Deferred patch bump |
| `@fontsource/ibm-plex-mono` | `5.3.0` | `5.3.2` | Deferred patch bump |
| `@fontsource/instrument-serif` | `5.3.0` | `5.3.1` | Deferred patch bump |
| `lucide-react` | `1.75.0` | `1.88.0` | Deferred minor bump |
| `next` | `16.4.6` | `16.5.1` | Deferred minor bump (verify App Router build + headers before bumping) |
| `playwright-core` | `1.65.1` | `1.65.2` | Deferred patch bump |
| `wrangler` | `4.165.0` | `4.171.1` | Deferred minor bump |
| `cf` | `1.0.0-rc.1` | `1.0.0-rc.8` *(pre-release)* | **Preserved** (`-rc` version pinned intentionally) |
| `react` / `react-dom` | `19.3.1` | `19.3.1` | Up to date |
| `three` | `0.187.0` | `0.187.0` | Up to date |
| `esbuild` | `0.28.2` | `0.28.2` | Up to date |
| `gltfpack` | `1.3.0` | `1.3.0` | Up to date |
