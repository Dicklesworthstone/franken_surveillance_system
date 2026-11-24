# Lean 4 Formal Proof Targets

## Verified Proofs

- **`FORMAL-001` — Region closure leaves no live obligations** (`proofs/lean4/Formal001RegionClosure.lean`, bead `fss-x4a.1.23.1`):
  - **Toolchain:** `leanprover/lean4:v4.32.0` (standard `Init` only; zero external dependencies, zero `sorryAx`, zero custom axioms; audited via `#print axioms` — only `[propext]` or zero axioms).
  - **Scope:** 16 unbounded machine-checked theorems covering `FORMAL-001` main safety (no `Closed` or `Finalizing` region holds any `Pending` obligation), zero active tasks on closure, bottom-up child closure with `QuiescenceProof`, `INV-006` durable reconciliation-note requirement for `Indeterminate` obligations, multi-step `Closed` region absorption (no reopen or post-close mutation), lifecycle state-rank monotonicity, obligation non-reversion to `Pending`, terminal obligation immutability (`Verified`/`Failed`/`Cancelled`), arbitrary-depth closed-subtree quiescence induction, constructive two-level liveness witness, and four minimized negative-control counterexamples proving each safety guard is strictly necessary.
  - **Executable conformance:** `crates/fss-runtime/tests/formal_001_region_closure_conformance.rs` replays every modeled transition, all four negative controls, finite capacity ceilings (`MAX_TASKS_PER_REGION`, `MAX_OBLIGATIONS_PER_REGION`), `QuiescenceProof` digest integrity, and 500 seeded 25-step adversarial schedules against real `fss_core::RegionTree`, `fss_runtime::AuthorityCx`, and `fss_runtime::obligation::tree_report`.
  - **Abstraction gap:** Lean models unbounded `Nat` IDs and abstracts SHA-256 digests and finite `usize`/`u64` capacity bounds; Rust production enforces finite capacity ceilings, checked `u64` subtree count aggregation, and cryptographic `QuiescenceProof` digests (explicitly verified in the executable conformance suite).
  - **Verification entrypoint:** `scripts/e2e/run.sh scripts/e2e/formal_001_region_closure.sh`.

- **`FORMAL-002` — Root manifest is never visible before all referenced objects are durable** (`proofs/lean4/Formal002RootLastPublication.lean`, bead `fss-x4a.1.23.2`):
  - **Toolchain:** `leanprover/lean4:v4.32.0` (standard `Init` only; zero external dependencies, zero `sorryAx`, zero custom axioms; `[propext]` only).
  - **Scope:** Machine-checked unbounded theorems proving durable-object and durable-manifest monotonicity across arbitrary steps including crashes, inductive `RootLastInv` preservation, multi-step `reachable_root_last_safety` (no slot is ever `visible` or `durable` before its manifest body and every referenced child object are durable), `crash_clears_staged_slot`, and constructive `negative_control_root_before_child_violates_inv`.
  - **Verification entrypoint:** `elan run leanprover/lean4:v4.32.0 lean proofs/lean4/Formal002RootLastPublication.lean`.

- **`FORMAL-003` — One idempotency key creates at most one committed alert effect** (`proofs/lean4/Formal003IdempotentAlertEffect.lean`, bead `fss-x4a.1.23.3`):
  - **Toolchain:** `leanprover/lean4:v4.32.0` (standard `Init` only; zero external dependencies, zero `sorryAx`, zero custom axioms; `[propext, Quot.sound]` only).
  - **Scope:** Unbounded machine-checked proofs of the `fss-runtime::effect::EffectCoordinator` two-phase effect protocol across arbitrary finite traces: `formal003_at_most_one_committed_alert_effect` (`dispatches <= 1`), `duplicate_commit_is_noop`, `cancelled_stays_zero_dispatches`, `drifted_or_expired_commit_never_dispatches`, `reconcile_never_redispatches`, and `cross_key_isolation`.
  - **Verification entrypoint:** `elan run leanprover/lean4:v4.32.0 lean proofs/lean4/Formal003IdempotentAlertEffect.lean`.

- **`FORMAL-004` — Stale lease fences cannot mutate PTZ/policy/activation state** (`proofs/lean4/Formal004StaleLeaseFence.lean`, bead `fss-x4a.1.23.4`):
  - **Toolchain:** `leanprover/lean4:v4.32.0` (standard `Init` only; zero external dependencies, zero `sorryAx`, zero custom axioms; audited via `#print axioms` — constructive `[propext, Quot.sound]` only).
  - **Scope:** 14 unbounded machine-checked theorems covering `WellFormed` preservation across `acquire`/`renew`/`release`/`revoke`/`mutateProtected`, single-step and multi-step `currentFence` monotonicity, zero-fence rejection, stale-fence refusal (`presented < currentFence`), immediate post-`revoke` and post-`release` refusal, expiry cutoff enforcement (`now >= expiresAt`), permanent anti-zombie refusal across arbitrary reachable futures after expiry takeover, single-writer exclusivity (`holderB != lA.holder`), `INV-054` privacy-keepout refusal, state-version increment attribution to exact current live fences, and a constructive negative-control counterexample proving removing `presented = currentFence` admits zombie mutation.
  - **Executable conformance:** `crates/fss-reference/tests/fss_050_ptz_prepare_commit_leases.rs` (`FSS-050`), `crates/fss-reference/tests/fss_045_profile_t_media_config.rs` (`FSS-045`), and `crates/fss-runtime/src/lease.rs` tests.
  - **Abstraction gap:** Lean models unbounded `Nat` fences and `Int` timestamps; Rust enforces `u64` fence exhaustion (`FenceSourceExhausted`), checked `i128` expiry arithmetic (`ExpiryOverflow`), and cryptographic SHA-256 request/policy/receipt digests.
  - **Verification entrypoint:** `elan run leanprover/lean4:v4.32.0 lean proofs/lean4/Formal004StaleLeaseFence.lean` (plus `scripts/e2e/run.sh scripts/e2e/fss_050_ptz_prepare_commit_leases.sh` and `scripts/e2e/run.sh scripts/e2e/fss_045_profile_t_media_config.sh`).

- **`FORMAL-005` — Event belief intervals remain valid under evidence fusion rules** (`proofs/lean4/Formal005BeliefIntervalValidity.lean`, bead `fss-x4a.1.23.5`):
  - **Toolchain:** `leanprover/lean4:v4.32.0` (standard `Init` only; zero external dependencies, zero `sorryAx`, zero custom axioms; audited via `#print axioms`).
  - **Scope:** 18 unbounded machine-checked theorems covering micro-probability `BeliefInterval` (`crates/fss-core/src/belief.rs`: vacuous identity, convex hull idempotence/commutativity/containment/non-inflation, exact intersection soundness, disjoint-interval contradiction refusal), integer milliban `LlrInterval` & common-cause hull-cluster fusion (`crates/fss-fusion`: additive soundness, missing/uncalibrated `[0,0]` neutrality, `n`-fold duplicate cluster zero double-counting, arbitrary-cluster-list posterior validity & soundness), `INV-005` coverage-gap and uncalibrated-observation anti-rejection safety, and a constructive negative control proving naive summation double-counts dependent evidence.
  - **Abstraction gap:** Lean models unbounded `Int` milliban log-odds and `0..=1_000_000` micro-probabilities; Rust enforces finite `MAX_ABS_LLR`/`MAX_EVIDENCE` bounds and outward-rounded probability display lookup tables.
  - **Verification entrypoint:** `elan run leanprover/lean4:v4.32.0 lean proofs/lean4/Formal005BeliefIntervalValidity.lean`.

- **`FORMAL-006` — Deletion completion implies no reachable controlled derivative remains** (`proofs/lean4/Formal006DeletionReachability.lean`, bead `fss-x4a.1.23.6`):
  - **Toolchain:** `leanprover/lean4:v4.32.0` (standard `Init` only; zero external dependencies, zero `sorryAx`, zero custom axioms; main theorem depends on ZERO axioms!).
  - **Scope:** Unbounded graph-closure proofs of `FSS-037` / `INV-020` / `INV-021`: `formal006_deletion_completion_no_reachable_live_derivative`, `applyCompleteDeletion_preserves_inv`, `hold_free_deletion_preserves_all_held`, `addDerivativeGuarded_preserves_inv`, and constructive `negative_control_partial_deletion_violates_inv`.
  - **Verification entrypoint:** `elan run leanprover/lean4:v4.32.0 lean proofs/lean4/Formal006DeletionReachability.lean`.

- **`FORMAL-007` — Generation activation is atomic for readers** (`proofs/lean4/Formal007AtomicGenerationActivation.lean`, bead `fss-x4a.1.23.7`):
  - **Toolchain:** `leanprover/lean4:v4.32.0` (standard `Init` only; zero external dependencies, zero `sorryAx`, zero custom axioms; `[propext]` only).
  - **Scope:** Unbounded MVCC snapshot-isolation proofs of `INV-016` / `INV-021` / `FSS-034` / `FSS-068`: `formal007_new_reader_observes_complete_atomic_generation`, `formal007_pinned_reader_isolated_from_future_activations`, `sealed_slot_immutable_trace`, and `activating_unsealed_generation_is_noop`.
  - **Verification entrypoint:** `elan run leanprover/lean4:v4.32.0 lean proofs/lean4/Formal007AtomicGenerationActivation.lean`.

- **`FORMAL-008` — Cancellation never publishes an uncommitted staged artifact** (`proofs/lean4/Formal008CancellationNoUncommittedPublish.lean`, bead `fss-x4a.1.23.8`):
  - **Toolchain:** `leanprover/lean4:v4.32.0` (standard `Init` only; zero external dependencies, zero `sorryAx`, zero custom axioms).
  - **Scope:** Machine-checked unbounded theorems proving monotone `CancelPhase` progression (`active -> cancelRequested -> draining -> cancelled`), durable-commit preservation on late cancel, inductive `CancelPublishInv` preservation, single-step `no_commit_after_cancel_requested`, multi-step `reachable_cancel_never_publishes`, `cancelled_uncommitted_has_no_staged_or_visible`, and constructive `negative_control_unguarded_commit_publishes_after_cancel`.
  - **Verification entrypoint:** `elan run leanprover/lean4:v4.32.0 lean proofs/lean4/Formal008CancellationNoUncommittedPublish.lean`.

- **`FORMAL-009` — Privacy mask generation dominates remote-transfer authorization** (`proofs/lean4/Formal009PrivacyMaskDominatesTransfer.lean`, bead `fss-x4a.1.23.9`):
  - **Toolchain:** `leanprover/lean4:v4.32.0` (standard `Init` only; zero external dependencies, zero `sorryAx`, zero custom axioms; `[propext, Quot.sound]` only).
  - **Scope:** Unbounded machine-checked proofs of monotonic privacy-mask generation dominance over remote ATP export authorizations (`INV-020`, `INV-054`, `FSS-092`, `FSS-179`): `formal009_privacy_mask_dominates_remote_transfer`, `raw_unmasked_never_authorized`, `mask_upgrade_invalidates_stale_grants`, and `active_mask_generation_monotone`.
  - **Verification entrypoint:** `elan run leanprover/lean4:v4.32.0 lean proofs/lean4/Formal009PrivacyMaskDominatesTransfer.lean`.

- **`FORMAL-010` — Time uncertainty composition is conservative** (`proofs/lean4/Formal010TimeUncertainty.lean`, bead `fss-x4a.1.23.10`):
  - **Toolchain:** `leanprover/lean4:v4.32.0` (standard `Init` only; zero external dependencies, zero `sorryAx`, zero custom axioms; audited via `#print axioms`).
  - **Scope:** 24 machine-checked lemmas covering `CaptureInterval` soundness under asymmetric/skew widening, exact width monotonicity, additive widening composition, rigid shift invariance, convex hull soundness, gap preservation (`IntervalUnion::Disjoint` witness), strict/weak temporal precedence soundness and antitone weakening under widening, containment antitone weakening, multi-hop cross-camera transit propagation and `PhysicallyImpossible` conservativity, operational tolerance budget exceedance preservation, declared-source uncertainty floors (`ERR-NON-MONOTONE-NARROWING-001`), and three minimized constructive counterexamples (narrowing drops true instant, widening weakens precedence, cross-basis offset distortion).
  - **Executable conformance:** `crates/fss-core/tests/formal_010_time_uncertainty_conformance.rs` replays every modeled transition, counterexample witness, and finite-width `i128` overflow boundary against real `fss_core::CaptureInterval` / `CaptureIntervalWithBasis`.
  - **Abstraction gap:** Lean models unbounded `Int`/`Nat` nanoseconds; Rust production uses checked `i128`/`u128` failing closed with `ArithmeticOverflow` before wraparound (explicitly tested in the executable conformance suite). Physical NTP/PTP oscillator accuracy is outside the algebraic scope.
  - **Verification entrypoint:** `scripts/e2e/run.sh scripts/e2e/formal_010_time_uncertainty.sh`.

## Planned Targets

Additional planned mechanized invariants include event-state monotonicity, content-root reachability, policy-generation immutability, and deterministic decision fingerprints.
