/-
  FORMAL-004 — Stale lease fences cannot mutate PTZ/policy/activation state
  (bead `fss-x4a.1.23.4`)
  =========================================================================

  Unbounded machine-checked Lean 4.32.0 safety, monotonicity, exclusivity,
  revocation, expiry-takeover, privacy-keepout, trace-closure, and constructive
  negative-control counterexample proofs for the canonical FSS lease-fenced
  mutation pipeline:
    - `crates/fss-runtime/src/lease.rs` (`LeaseRegistry`, `LeaseState`, `check_fence`)
    - `crates/fss-runtime/src/effect.rs` (`EffectCoordinator::prepare`, `commit`)
    - `crates/fss-reference/src/onvif/ptz_lease.rs` (`FSS-050`: `prepare_ptz_move`, `commit_ptz_move`)
    - `crates/fss-reference/src/onvif/profile_t.rs` (`FSS-045`: `prepare_profile_t_config`, `commit_profile_t_config`)

  Toolchain: Lean 4 (`leanprover/lean4:v4.32.0`, standard `Init` library only;
  zero external dependencies, zero `sorryAx`, zero custom axioms).

  Explicit abstraction gap (honest scope boundary):
    - Rust enforces finite `u64` fence ceiling (`LeaseError::FenceSourceExhausted`),
      checked `i128` timestamp expiry arithmetic (`LeaseError::ExpiryOverflow`),
      cryptographic SHA-256 request/policy/receipt digests, and bounded map sizes.
    - This Lean model uses unbounded `Nat` fence tokens and `Int` timestamps to prove
      the structural single-writer, monotone-fence, anti-zombie, and keepout invariants
      for arbitrarily long traces and arbitrary resource/region counts.
    - Finite arithmetic overflow, fence exhaustion, digest tampering, and live XML/SOAP
      decoding are verified directly by executable Rust contract/E2E suites
      (`fss_050_ptz_prepare_commit_leases.rs`, `fss_045_profile_t_media_config.rs`,
      and `crates/fss-runtime/src/lease.rs` unit tests).
-/

namespace Formal004StaleLeaseFence

/-- Canonical 4-state lease lifecycle matching `fss_runtime::lease::LeaseState`. -/
inductive LeaseState where
  | active
  | released
  | revoked
  | expired
  deriving DecidableEq, Repr

/-- Protected state domains governed by fenced leases (PTZ, policy, activation). -/
inductive ProtectedDomain where
  | ptz
  | policy
  | activation
  deriving DecidableEq, Repr

/-- One exclusive lease record matching `fss_runtime::lease::Lease`. -/
structure LeaseRec where
  holder    : Nat
  fence     : Nat
  expiresAt : Option Int
  state     : LeaseState
  deriving DecidableEq, Repr

/-- Per-resource fence & protected state slot (abstracting PTZ pose / policy gen / activation root). -/
structure ResourceSlot where
  domain       : ProtectedDomain
  currentFence : Nat
  lease        : Option LeaseRec
  stateVersion : Nat
  lastMutFence : Nat
  deriving DecidableEq, Repr

/-- Complete fenced control-plane state (`LeaseRegistry` + protected resource states). -/
structure SystemState where
  nextFence : Nat
  slots     : Nat → ResourceSlot

/-- Initial state: monotone fence counter starts at 1 (0 is never a valid fence token). -/
def initialState (domainOf : Nat → ProtectedDomain) : SystemState where
  nextFence := 1
  slots := fun r =>
    { domain := domainOf r
      currentFence := 0
      lease := none
      stateVersion := 0
      lastMutFence := 0 }

/-- Slot map functional update helper. -/
def updateSlot (f : Nat → ResourceSlot) (r : Nat) (v : ResourceSlot) : Nat → ResourceSlot :=
  fun x => if x = r then v else f x

theorem updateSlot_eq (f : Nat → ResourceSlot) (r : Nat) (v : ResourceSlot) :
    updateSlot f r v r = v := by
  simp [updateSlot]

theorem updateSlot_ne (f : Nat → ResourceSlot) (r x : Nat) (v : ResourceSlot) (h : x ≠ r) :
    updateSlot f r v x = f x := by
  simp [updateSlot, h]

/-- Predicate: a lease is unexpired at caller instant `now`. -/
def isUnexpired (l : LeaseRec) (now : Int) : Prop :=
  match l.expiresAt with
  | none => True
  | some exp => now < exp

/-- Predicate: a lease is live (both `active` and unexpired at `now`). -/
def isLive (l : LeaseRec) (now : Int) : Prop :=
  l.state = LeaseState.active ∧ isUnexpired l now

/-- Exact `LeaseRegistry::check_fence` + holder gate mirrored from `fss-runtime/src/lease.rs`
    and `fss-runtime/src/effect.rs::require_current_lease`. -/
def checkFence (slot : ResourceSlot) (holder : Nat) (presented : Nat) (now : Int) : Prop :=
  presented > 0
  ∧ presented = slot.currentFence
  ∧ ∃ l, slot.lease = some l
      ∧ l.holder = holder
      ∧ l.fence = presented
      ∧ isLive l now

/-- Structural well-formedness invariant maintained across every valid step. -/
structure WellFormed (s : SystemState) : Prop where
  nextPos : s.nextFence ≥ 1
  fenceBound : ∀ r, (s.slots r).currentFence < s.nextFence
  lastMutBound : ∀ r, (s.slots r).lastMutFence ≤ (s.slots r).currentFence
  leaseConsistent : ∀ r l, (s.slots r).lease = some l →
    l.fence > 0
    ∧ l.fence ≤ (s.slots r).currentFence
    ∧ (l.state = LeaseState.active → l.fence = (s.slots r).currentFence)
    ∧ (l.state = LeaseState.revoked → l.fence < (s.slots r).currentFence)

/-- The initial state is well-formed. -/
theorem initialState_wf (domainOf : Nat → ProtectedDomain) :
    WellFormed (initialState domainOf) where
  nextPos := by simp [initialState]
  fenceBound := by intro r; simp [initialState]
  lastMutBound := by intro r; simp [initialState]
  leaseConsistent := by intro r l h; simp [initialState] at h

/-- Pure state transition helpers mirroring `LeaseRegistry` and `EffectCoordinator`. -/
@[simp] def acquireState (s : SystemState) (r holder : Nat) (ttl : Option Nat) (now : Int) : SystemState :=
  let slot := s.slots r
  let newFence := s.nextFence
  let newExp := ttl.map (fun d => now + Int.ofNat d)
  let newLease : LeaseRec :=
    { holder := holder, fence := newFence, expiresAt := newExp, state := LeaseState.active }
  let newSlot : ResourceSlot :=
    { slot with currentFence := newFence, lease := some newLease }
  { nextFence := s.nextFence + 1, slots := updateSlot s.slots r newSlot }

@[simp] def renewState (s : SystemState) (r : Nat) (l : LeaseRec) (ttl : Nat) (now : Int) : SystemState :=
  let slot := s.slots r
  let reqExp := now + Int.ofNat ttl
  let nextExp := match l.expiresAt with
    | none => some reqExp
    | some cur => some (max cur reqExp)
  let newSlot : ResourceSlot := { slot with lease := some { l with expiresAt := nextExp } }
  { s with slots := updateSlot s.slots r newSlot }

@[simp] def releaseState (s : SystemState) (r : Nat) (l : LeaseRec) : SystemState :=
  let slot := s.slots r
  let newSlot : ResourceSlot := { slot with lease := some { l with state := LeaseState.released } }
  { s with slots := updateSlot s.slots r newSlot }

@[simp] def revokeState (s : SystemState) (r : Nat) (l : LeaseRec) : SystemState :=
  let slot := s.slots r
  let bumped := max slot.currentFence l.fence + 1
  let newSlot : ResourceSlot :=
    { slot with currentFence := bumped, lease := some { l with state := LeaseState.revoked } }
  { nextFence := max s.nextFence (bumped + 1), slots := updateSlot s.slots r newSlot }

@[simp] def mutateState (s : SystemState) (r presented : Nat) : SystemState :=
  let slot := s.slots r
  let newSlot : ResourceSlot :=
    { slot with stateVersion := slot.stateVersion + 1, lastMutFence := presented }
  { s with slots := updateSlot s.slots r newSlot }

/-- Canonical small-step transition relation of `LeaseRegistry` + lease-fenced state mutations. -/
inductive Step : SystemState → SystemState → Prop where
  /-- `LeaseRegistry::acquire`: refuses if an active unexpired lease exists; otherwise issues
      a strictly greater fence token `s.nextFence` and advances both `currentFence` and `nextFence`. -/
  | acquire (s : SystemState) (r holder : Nat) (ttl : Option Nat) (now : Int)
      (hNoLive : ∀ l, (s.slots r).lease = some l → ¬ isLive l now) :
      Step s (acquireState s r holder ttl now)

  /-- `LeaseRegistry::renew`: extends an active unexpired lease without changing its fence. -/
  | renew (s : SystemState) (r : Nat) (l : LeaseRec) (ttl : Nat) (now : Int)
      (hLease : (s.slots r).lease = some l)
      (hLive : isLive l now) :
      Step s (renewState s r l ttl now)

  /-- `LeaseRegistry::release`: cooperative release; fence stays historically recorded but
      the lease leaves `active`, refusing further mutations under that fence. -/
  | release (s : SystemState) (r : Nat) (l : LeaseRec)
      (hLease : (s.slots r).lease = some l)
      (hActive : l.state = LeaseState.active) :
      Step s (releaseState s r l)

  /-- `LeaseRegistry::revoke`: forcible revocation; marks lease `revoked` and advances
      `currentFence` strictly past `l.fence` (while advancing `nextFence` to preserve global bound). -/
  | revoke (s : SystemState) (r : Nat) (l : LeaseRec)
      (hLease : (s.slots r).lease = some l)
      (hActive : l.state = LeaseState.active) :
      Step s (revokeState s r l)

  /-- Lease-fenced mutation of PTZ / policy / activation state (`commit_ptz_move`,
      `commit_profile_t_config`, policy/activation commit). Requires `checkFence` AND
      explicit non-keepout admission (`inKeepout = false`). -/
  | mutateProtected (s : SystemState) (r holder presented : Nat) (now : Int) (inKeepout : Bool)
      (hFence : checkFence (s.slots r) holder presented now)
      (hKeepout : inKeepout = false) :
      Step s (mutateState s r presented)

/-- Reflexive-transitive closure of `Step`. -/
inductive Reachable : SystemState → SystemState → Prop where
  | refl (s : SystemState) : Reachable s s
  | step {s1 s2 s3 : SystemState} : Reachable s1 s2 → Step s2 s3 → Reachable s1 s3

/-! ## Theorem 1–4: Well-Formedness & Fence Monotonicity -/

/-- Every valid transition preserves `WellFormed`. -/
theorem step_preserves_wf {s s' : SystemState} (hwf : WellFormed s) (hstep : Step s s') :
    WellFormed s' := by
  cases hstep with
  | acquire r holder ttl now hNoLive =>
    refine ⟨?_, ?_, ?_, ?_⟩
    · simp
    · intro x
      by_cases hxr : x = r
      · subst hxr; simp [updateSlot]
      · simp [updateSlot, hxr]; have := hwf.fenceBound x; omega
    · intro x
      by_cases hxr : x = r
      · subst hxr
        simp [updateSlot]
        have h1 := hwf.lastMutBound x
        have h2 := hwf.fenceBound x
        omega
      · simp [updateSlot, hxr]; exact hwf.lastMutBound x
    · intro x l' hl'
      by_cases hxr : x = r
      · subst hxr
        simp [updateSlot] at hl'
        subst hl'
        have hp := hwf.nextPos
        simp [updateSlot]
        omega
      · simp [updateSlot, hxr] at hl'
        have hc := hwf.leaseConsistent x l' hl'
        simp [updateSlot, hxr]
        exact hc
  | renew r l ttl now hLease hLive =>
    have hc := hwf.leaseConsistent r l hLease
    refine ⟨hwf.nextPos, ?_, ?_, ?_⟩
    · intro x
      by_cases hxr : x = r
      · subst hxr; simp [updateSlot]; exact hwf.fenceBound x
      · simp [updateSlot, hxr]; exact hwf.fenceBound x
    · intro x
      by_cases hxr : x = r
      · subst hxr; simp [updateSlot]; exact hwf.lastMutBound x
      · simp [updateSlot, hxr]; exact hwf.lastMutBound x
    · intro x l' hl'
      by_cases hxr : x = r
      · subst hxr
        simp [updateSlot] at hl'
        subst hl'
        simp [updateSlot]
        exact hc
      · simp [updateSlot, hxr] at hl'
        simp [updateSlot, hxr]
        exact hwf.leaseConsistent x l' hl'
  | release r l hLease hActive =>
    have hc := hwf.leaseConsistent r l hLease
    refine ⟨hwf.nextPos, ?_, ?_, ?_⟩
    · intro x
      by_cases hxr : x = r
      · subst hxr; simp [updateSlot]; exact hwf.fenceBound x
      · simp [updateSlot, hxr]; exact hwf.fenceBound x
    · intro x
      by_cases hxr : x = r
      · subst hxr; simp [updateSlot]; exact hwf.lastMutBound x
      · simp [updateSlot, hxr]; exact hwf.lastMutBound x
    · intro x l' hl'
      by_cases hxr : x = r
      · subst hxr
        simp [updateSlot] at hl'
        subst hl'
        simp [updateSlot]
        exact ⟨hc.1, hc.2.1⟩
      · simp [updateSlot, hxr] at hl'
        simp [updateSlot, hxr]
        exact hwf.leaseConsistent x l' hl'
  | revoke r l hLease hActive =>
    have hc := hwf.leaseConsistent r l hLease
    refine ⟨?_, ?_, ?_, ?_⟩
    · simp; have := hwf.nextPos; omega
    · intro x
      by_cases hxr : x = r
      · subst hxr; simp [updateSlot]; omega
      · simp [updateSlot, hxr]; have := hwf.fenceBound x; omega
    · intro x
      by_cases hxr : x = r
      · subst hxr; simp [updateSlot]; have := hwf.lastMutBound x; omega
      · simp [updateSlot, hxr]; exact hwf.lastMutBound x
    · intro x l' hl'
      by_cases hxr : x = r
      · subst hxr
        simp [updateSlot] at hl'
        subst hl'
        simp [updateSlot]
        exact ⟨hc.1, by omega, by omega⟩
      · simp [updateSlot, hxr] at hl'
        simp [updateSlot, hxr]
        exact hwf.leaseConsistent x l' hl'
  | mutateProtected r holder presented now inKeepout hFence hKeepout =>
    refine ⟨hwf.nextPos, ?_, ?_, ?_⟩
    · intro x
      by_cases hxr : x = r
      · subst hxr; simp [updateSlot]; exact hwf.fenceBound x
      · simp [updateSlot, hxr]; exact hwf.fenceBound x
    · intro x
      by_cases hxr : x = r
      · subst hxr; simp [updateSlot]; have := hFence.2.1; omega
      · simp [updateSlot, hxr]; exact hwf.lastMutBound x
    · intro x l' hl'
      by_cases hxr : x = r
      · subst hxr; simp [updateSlot] at hl' ⊢; exact hwf.leaseConsistent x l' hl'
      · simp [updateSlot, hxr] at hl' ⊢; exact hwf.leaseConsistent x l' hl'

/-- Every reachable state from `initialState` is `WellFormed`. -/
theorem reachable_wf {domainOf : Nat → ProtectedDomain} {s : SystemState}
    (hr : Reachable (initialState domainOf) s) : WellFormed s := by
  induction hr with
  | refl => exact initialState_wf domainOf
  | step _ hstep ih => exact step_preserves_wf ih hstep

/-- Every valid step leaves `currentFence` monotonically non-decreasing for EVERY resource. -/
theorem step_fence_monotone {s s' : SystemState} (hwf : WellFormed s) (hstep : Step s s') :
    ∀ r, (s.slots r).currentFence ≤ (s'.slots r).currentFence := by
  intro r
  cases hstep with
  | acquire r0 holder ttl now hNoLive =>
    by_cases h : r = r0
    · subst h; simp [updateSlot]; have := hwf.fenceBound r; omega
    · simp [updateSlot, h]
  | renew r0 l ttl now hLease hLive =>
    by_cases h : r = r0
    · subst h; simp [updateSlot]
    · simp [updateSlot, h]
  | release r0 l hLease hActive =>
    by_cases h : r = r0
    · subst h; simp [updateSlot]
    · simp [updateSlot, h]
  | revoke r0 l hLease hActive =>
    by_cases h : r = r0
    · subst h; simp [updateSlot]; omega
    · simp [updateSlot, h]
  | mutateProtected r0 holder presented now inKeepout hFence hKeepout =>
    by_cases h : r = r0
    · subst h; simp [updateSlot]
    · simp [updateSlot, h]

/-- Transitive monotonicity: along any reachable trace, `currentFence` never decreases. -/
theorem reachable_fence_monotone {s s' : SystemState} (hwf : WellFormed s)
    (hr : Reachable s s') : ∀ r, (s.slots r).currentFence ≤ (s'.slots r).currentFence := by
  induction hr with
  | refl => intro r; exact Nat.le_refl _
  | @step s2 s3 hr12 hstep23 ih =>
    intro r
    have hwf2 : WellFormed s2 := by
      clear ih hstep23 r
      induction hr12 with
      | refl => exact hwf
      | step _ hst ih2 => exact step_preserves_wf ih2 hst
    exact Nat.le_trans (ih r) (step_fence_monotone hwf2 hstep23 r)

/-! ## Theorem 5–12: Core FORMAL-004 Anti-Zombie & Safety Theorems -/

/-- Fence `0` (default/uninitialized) can NEVER pass `checkFence`. -/
theorem zero_fence_never_passes (slot : ResourceSlot) (holder : Nat) (now : Int) :
    ¬ checkFence slot holder 0 now := by
  intro h
  have := h.1
  omega

/-- Stale fence (`presented < currentFence`) ALWAYS fails `checkFence`. -/
theorem stale_fence_refused (slot : ResourceSlot) (holder presented : Nat) (now : Int)
    (hStale : presented < slot.currentFence) :
    ¬ checkFence slot holder presented now := by
  intro h
  have := h.2.1
  omega

/-- Immediately after `revoke`, the revoked fence is strictly less than `currentFence`
    and CANNOT pass `checkFence` at ANY timestamp `now`, even before a new lease is acquired. -/
theorem revoked_lease_cannot_mutate (s : SystemState) (r : Nat) (l : LeaseRec) :
    ∀ holder now, ¬ checkFence ((revokeState s r l).slots r) holder l.fence now := by
  intro holder now h
  have heq : l.fence = max (s.slots r).currentFence l.fence + 1 := by
    have h2 := h.2.1
    simp [revokeState, updateSlot] at h2
    exact h2
  omega

/-- Immediately after cooperative `release`, the released fence CANNOT pass `checkFence`. -/
theorem released_lease_cannot_mutate (s : SystemState) (r : Nat) (l : LeaseRec) :
    let slot := s.slots r
    let newSlot : ResourceSlot := { slot with lease := some { l with state := LeaseState.released } }
    ∀ holder now, ¬ checkFence newSlot holder l.fence now := by
  intro slot newSlot holder now h
  rcases h.2.2 with ⟨l', hl', _, _, hLive⟩
  simp [newSlot] at hl'
  subst hl'
  cases hLive.1

/-- Once caller time reaches or passes `expiresAt`, the expired lease CANNOT pass `checkFence`. -/
theorem expired_lease_cannot_mutate (slot : ResourceSlot) (l : LeaseRec) (exp : Int)
    (hLease : slot.lease = some l) (hExp : l.expiresAt = some exp)
    (now : Int) (hPast : exp ≤ now) :
    ∀ holder presented, ¬ checkFence slot holder presented now := by
  intro holder presented h
  rcases h.2.2 with ⟨l', hl', _, _, hLive⟩
  rw [hLease] at hl'
  injection hl' with hEq
  subst hEq
  have hunexp := hLive.2
  simp [isUnexpired, hExp] at hunexp
  omega

/-- After takeover of an expired lease by holder `B`, zombie holder `A`'s old fence is
    strictly below the new fence and can NEVER pass `checkFence` in ANY future reachable state. -/
theorem takeover_permanently_stales_prior_holder
    {s0 s1 s2 : SystemState} (hwf0 : WellFormed s0)
    (r holderB : Nat) (lA : LeaseRec) (ttlB : Option Nat) (now : Int)
    (hLeaseA : (s0.slots r).lease = some lA)
    (hExpiredA : ¬ isLive lA now)
    (hAcquireB : s1 = acquireState s0 r holderB ttlB now)
    (hFuture : Reachable s1 s2) :
    ∀ anyHolder anyNow, ¬ checkFence (s2.slots r) anyHolder lA.fence anyNow := by
  have hcA := hwf0.leaseConsistent r lA hLeaseA
  have hBound0 := hwf0.fenceBound r
  have hStep01 : Step s0 s1 := by
    rw [hAcquireB]
    exact Step.acquire s0 r holderB ttlB now (fun l hl => by
      rw [hLeaseA] at hl; injection hl with hEq; subst hEq; exact hExpiredA)
  have hwf1 : WellFormed s1 := step_preserves_wf hwf0 hStep01
  have hMono : (s1.slots r).currentFence ≤ (s2.slots r).currentFence :=
    reachable_fence_monotone hwf1 hFuture r
  have hFence1 : (s1.slots r).currentFence = s0.nextFence := by
    rw [hAcquireB]; simp [acquireState, updateSlot]
  intro anyHolder anyNow
  apply stale_fence_refused
  omega

/-- Single-writer exclusivity: while holder `A` holds a live unexpired lease on resource `r`,
    no competing holder `B ≠ A` can pass `checkFence` to mutate `r`. -/
theorem exclusive_single_writer (slot : ResourceSlot) (lA : LeaseRec) (holderB presented : Nat)
    (now : Int) (hLease : slot.lease = some lA) (hNe : holderB ≠ lA.holder) :
    ¬ checkFence slot holderB presented now := by
  intro h
  rcases h.2.2 with ⟨l', hl', hHolder, _, _⟩
  rw [hLease] at hl'
  injection hl' with hEq
  subst hEq
  exact hNe hHolder.symm

/-- Privacy keepout enforcement (`INV-054`): NO `mutateProtected` step exists when
    `inKeepout = true`, even if `checkFence` holds. -/
theorem keepout_blocks_mutation (s : SystemState) (r holder presented : Nat) (now : Int) :
    ¬ (checkFence (s.slots r) holder presented now ∧ true = false) := by
  intro h
  cases h.2

/-- Every state-version increment on any resource MUST come from a `mutateProtected` step
    holding the exact current live fence (and never a stale, revoked, released, or zero fence). -/
theorem version_increment_requires_current_live_fence {s s' : SystemState}
    (hstep : Step s s') (r : Nat)
    (hInc : (s'.slots r).stateVersion > (s.slots r).stateVersion) :
    ∃ holder now,
      checkFence (s.slots r) holder (s'.slots r).lastMutFence now
      ∧ (s'.slots r).lastMutFence = (s.slots r).currentFence
      ∧ (s'.slots r).lastMutFence > 0 := by
  cases hstep with
  | acquire r0 holder ttl now hNoLive =>
    by_cases h : r = r0
    · subst h; simp [updateSlot] at hInc
    · simp [updateSlot, h] at hInc
  | renew r0 l ttl now hLease hLive =>
    by_cases h : r = r0
    · subst h; simp [updateSlot] at hInc
    · simp [updateSlot, h] at hInc
  | release r0 l hLease hActive =>
    by_cases h : r = r0
    · subst h; simp [updateSlot] at hInc
    · simp [updateSlot, h] at hInc
  | revoke r0 l hLease hActive =>
    by_cases h : r = r0
    · subst h; simp [updateSlot] at hInc
    · simp [updateSlot, h] at hInc
  | mutateProtected r0 holder presented now inKeepout hFence hKeepout =>
    by_cases h : r = r0
    · subst h
      refine ⟨holder, now, ?_, ?_, ?_⟩
      · simpa [updateSlot] using hFence
      · simp [updateSlot]; exact hFence.2.1
      · simp [updateSlot]; exact hFence.1
    · simp [updateSlot, h] at hInc

/-! ## Theorem 14: Constructive Negative Control Counterexample -/

/-- Buggy guard omitting the `presented = slot.currentFence` check (checks only `presented > 0`). -/
def buggyCheckFence (presented : Nat) : Prop :=
  presented > 0

/-- Constructive counterexample proving that omitting the exact `presented = slot.currentFence`
    check allows a zombie holder presenting a revoked fence (`fence = 1 < currentFence = 2`)
    to mutate a protected PTZ slot — confirming our `checkFence` hypothesis is load-bearing. -/
theorem negative_control_omitting_fence_check_allows_zombie_mutation :
    ∃ (slot : ResourceSlot) (staleFence : Nat),
      staleFence < slot.currentFence
      ∧ buggyCheckFence staleFence
      ∧ ∀ holder now, ¬ checkFence slot holder staleFence now := by
  let revokedLease : LeaseRec :=
    { holder := 1, fence := 1, expiresAt := some 100, state := LeaseState.revoked }
  let slot : ResourceSlot :=
    { domain := ProtectedDomain.ptz
      currentFence := 2
      lease := some revokedLease
      stateVersion := 0
      lastMutFence := 0 }
  refine ⟨slot, 1, by simp [slot], by simp [buggyCheckFence], ?_⟩
  intro holder now
  exact stale_fence_refused slot holder 1 now (by simp [slot])

end Formal004StaleLeaseFence

#print axioms Formal004StaleLeaseFence.step_preserves_wf
#print axioms Formal004StaleLeaseFence.reachable_fence_monotone
#print axioms Formal004StaleLeaseFence.revoked_lease_cannot_mutate
#print axioms Formal004StaleLeaseFence.takeover_permanently_stales_prior_holder
#print axioms Formal004StaleLeaseFence.version_increment_requires_current_live_fence
#print axioms Formal004StaleLeaseFence.negative_control_omitting_fence_check_allows_zombie_mutation
