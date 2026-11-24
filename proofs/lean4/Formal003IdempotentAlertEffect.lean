/-!
  FORMAL-003 (`fss-x4a.1.23.3`): One idempotency key creates at most one committed alert effect.

  Constructive zero-sorry Lean 4.32.0 proof of the `fss-runtime::effect::EffectCoordinator`
  two-phase effect protocol (`Prepared -> Committed -> Observed -> Verified | Cancelled | Failed | Indeterminate`,
  `INV-016`, `INV-026`, `EFFECT-ALERT-001`) across arbitrary finite traces of prepare, duplicate
  retry, lease/precondition expiry, commit, cancellation, lost-ACK indeterminate failure, and
  operator reconciliation transitions.

  Model boundary & abstraction gap:
  - Models unbounded finite traces over arbitrary `IdempotencyKey` (`Nat`), precondition digests,
    and timestamps, tracking per-key lifecycle phase and cumulative external dispatch count.
  - Assumes durable append-only journal persistence before external dispatch (`commit` records
    durably before emitting to the network; verified separately by `FORMAL-002` root-last
    publication and Rust crash-recovery tests).
-/

namespace Fss.Formal003

/-- Canonical lifecycle state matching `fss_runtime::effect::EffectState`. -/
inductive EffectPhase where
  | absent
  | prepared (preconditionDigest : Nat) (expiresAt : Nat)
  | committed
  | observed
  | verified
  | cancelled
  | failed
  | indeterminate
  deriving DecidableEq, Repr

/-- Journal entry for one idempotency key, including cumulative external dispatches. -/
structure KeyRecord where
  phase : EffectPhase
  dispatches : Nat
  deriving DecidableEq, Repr

/-- Whole coordinator state: map from idempotency key to record. -/
abbrev CoordState := Nat → KeyRecord

/-- Initial empty coordinator state: every key is absent with 0 dispatches. -/
def initState : CoordState := fun _ => { phase := .absent, dispatches := 0 }

/-- Atomic transitions of the effect coordinator. -/
inductive CoordEvent where
  /-- Prepare a new key (idempotent no-op if already present). -/
  | prepare (key : Nat) (precond : Nat) (expiresAt : Nat)
  /-- Attempt to commit a prepared key with observed precondition and timestamp. -/
  | commit (key : Nat) (observedPrecond : Nat) (now : Nat)
  /-- Cancel a prepared key before commit (no external dispatch). -/
  | cancelBeforeCommit (key : Nat)
  /-- Record external delivery observation after commit. -/
  | observe (key : Nat)
  /-- Verify delivery receipt after observation. -/
  | verify (key : Nat)
  /-- Lost ACK / ambiguous network failure after commit -> Indeterminate. -/
  | markIndeterminate (key : Nat)
  /-- Explicit operator reconciliation of an Indeterminate effect (never re-dispatches!). -/
  | reconcileIndeterminate (key : Nat) (succeeded : Bool)
  deriving DecidableEq, Repr

/-- Single-key deterministic transition function. -/
def stepRecord (rec : KeyRecord) (ev : CoordEvent) : KeyRecord :=
  match ev with
  | .prepare _ precond exp =>
      match rec.phase with
      | .absent => { phase := .prepared precond exp, dispatches := rec.dispatches }
      | _ => rec
  | .commit _ obsPrecond now =>
      match rec.phase with
      | .prepared precond exp =>
          if obsPrecond = precond ∧ now ≤ exp then
            { phase := .committed, dispatches := rec.dispatches + 1 }
          else
            { phase := .failed, dispatches := rec.dispatches }
      | _ => rec
  | .cancelBeforeCommit _ =>
      match rec.phase with
      | .prepared _ _ => { phase := .cancelled, dispatches := rec.dispatches }
      | _ => rec
  | .observe _ =>
      match rec.phase with
      | .committed => { phase := .observed, dispatches := rec.dispatches }
      | _ => rec
  | .verify _ =>
      match rec.phase with
      | .observed => { phase := .verified, dispatches := rec.dispatches }
      | _ => rec
  | .markIndeterminate _ =>
      match rec.phase with
      | .committed => { phase := .indeterminate, dispatches := rec.dispatches }
      | _ => rec
  | .reconcileIndeterminate _ succeeded =>
      match rec.phase with
      | .indeterminate =>
          { phase := if succeeded then .verified else .failed, dispatches := rec.dispatches }
      | _ => rec

/-- Target key of a coordinator event. -/
def eventKey : CoordEvent → Nat
  | .prepare k _ _ => k
  | .commit k _ _ => k
  | .cancelBeforeCommit k => k
  | .observe k => k
  | .verify k => k
  | .markIndeterminate k => k
  | .reconcileIndeterminate k _ => k

/-- State transition on the full key map. -/
def step (s : CoordState) (ev : CoordEvent) : CoordState :=
  fun k => if k = eventKey ev then stepRecord (s k) ev else s k

/-- Run a finite trace of coordinator events from state `s`. -/
def runTrace (s : CoordState) : List CoordEvent → CoordState
  | [] => s
  | ev :: rest => runTrace (step s ev) rest

/-- Inductive phase-dispatch coupling invariant for one key record. -/
def RecordSafe (r : KeyRecord) : Prop :=
  match r.phase with
  | .absent => r.dispatches = 0
  | .prepared _ _ => r.dispatches = 0
  | .cancelled => r.dispatches = 0
  | .committed => r.dispatches = 1
  | .observed => r.dispatches = 1
  | .verified => r.dispatches = 1
  | .indeterminate => r.dispatches = 1
  | .failed => r.dispatches ≤ 1

/-- Coordinator-wide safety invariant: every key satisfies `RecordSafe`. -/
def CoordSafe (s : CoordState) : Prop := ∀ k, RecordSafe (s k)

theorem init_safe : CoordSafe initState := by
  intro k
  simp [initState, RecordSafe]

theorem stepRecord_preserves_safe (r : KeyRecord) (ev : CoordEvent) (h : RecordSafe r) :
    RecordSafe (stepRecord r ev) := by
  cases ev with
  | prepare _ pre exp =>
      cases hp : r.phase <;> simp [stepRecord, RecordSafe, hp] at h ⊢ <;> exact h
  | commit _ obs now =>
      cases hp : r.phase with
      | prepared pre exp =>
          simp [RecordSafe, hp] at h
          by_cases hcond : obs = pre ∧ now ≤ exp
          · simp [stepRecord, hp, hcond, RecordSafe, h]
          · simp [stepRecord, hp, hcond, RecordSafe, h]
      | absent | committed | observed | verified | cancelled | failed | indeterminate =>
          simp [stepRecord, hp]
          exact h
  | cancelBeforeCommit _ =>
      cases hp : r.phase <;> simp [stepRecord, RecordSafe, hp] at h ⊢ <;> exact h
  | observe _ =>
      cases hp : r.phase <;> simp [stepRecord, RecordSafe, hp] at h ⊢ <;> exact h
  | verify _ =>
      cases hp : r.phase <;> simp [stepRecord, RecordSafe, hp] at h ⊢ <;> exact h
  | markIndeterminate _ =>
      cases hp : r.phase <;> simp [stepRecord, RecordSafe, hp] at h ⊢ <;> exact h
  | reconcileIndeterminate _ succ =>
      cases hp : r.phase with
      | indeterminate =>
          simp [RecordSafe, hp] at h
          cases succ <;> simp [stepRecord, hp, RecordSafe, h]
      | absent | prepared _ _ | committed | observed | verified | cancelled | failed =>
          simp [stepRecord, hp]
          exact h

theorem step_preserves_safe (s : CoordState) (ev : CoordEvent) (h : CoordSafe s) :
    CoordSafe (step s ev) := by
  intro k
  by_cases hk : k = eventKey ev
  · subst hk
    simp [step]
    exact stepRecord_preserves_safe (s (eventKey ev)) ev (h (eventKey ev))
  · simp [step, hk]
    exact h k

theorem runTrace_preserves_safe (s : CoordState) (tr : List CoordEvent) (h : CoordSafe s) :
    CoordSafe (runTrace s tr) := by
  induction tr generalizing s with
  | nil => exact h
  | cons ev rest ih => exact ih (step s ev) (step_preserves_safe s ev h)

/-- Helper: `RecordSafe r` directly implies `r.dispatches ≤ 1`. -/
theorem recordSafe_implies_at_most_one (r : KeyRecord) (h : RecordSafe r) : r.dispatches ≤ 1 := by
  cases hp : r.phase <;> simp [RecordSafe, hp] at h <;> omega

/-- **MAIN THEOREM (FORMAL-003):** Across ANY finite trace of prepare, duplicate retry,
    commit, cancel, observe, verify, indeterminate, and reconciliation events, every
    idempotency key creates at most ONE committed alert effect (`dispatches ≤ 1`). -/
theorem formal003_at_most_one_committed_alert_effect (tr : List CoordEvent) (k : Nat) :
    (runTrace initState tr k).dispatches ≤ 1 :=
  recordSafe_implies_at_most_one _ (runTrace_preserves_safe initState tr init_safe k)

/-- **Duplicate commit idempotency:** Once a key is `committed`, `observed`, `verified`,
    `indeterminate`, `cancelled`, or `failed`, any subsequent `commit` retry is a pure no-op. -/
theorem duplicate_commit_is_noop (r : KeyRecord) (k obs now : Nat)
    (hnotprep : ∀ p e, r.phase ≠ .prepared p e) :
    stepRecord r (.commit k obs now) = r := by
  cases hp : r.phase with
  | prepared p e => exact absurd hp (hnotprep p e)
  | absent | committed | observed | verified | cancelled | failed | indeterminate =>
      simp [stepRecord, hp]

/-- **Cancelled-before-commit permanence:** A cancelled key stays cancelled with 0 dispatches
    across ANY subsequent trace. -/
theorem cancelled_stays_zero_dispatches (s : CoordState) (tr : List CoordEvent) (k : Nat)
    (h : s k = { phase := .cancelled, dispatches := 0 }) :
    runTrace s tr k = { phase := .cancelled, dispatches := 0 } := by
  induction tr generalizing s with
  | nil => exact h
  | cons ev rest ih =>
      apply ih
      by_cases hk : k = eventKey ev
      · rw [step, if_pos hk, h]
        cases ev <;> simp [stepRecord]
      · simp [step, hk, h]

/-- **Stale precondition / expired lease refusal:** Committing with drifted precondition OR
    expired timestamp transitions to `failed` with 0 dispatches (never commits!). -/
theorem drifted_or_expired_commit_never_dispatches
    (pre exp obs now : Nat) (hbad : ¬ (obs = pre ∧ now ≤ exp)) (k : Nat) :
    stepRecord { phase := .prepared pre exp, dispatches := 0 } (.commit k obs now) =
      { phase := .failed, dispatches := 0 } := by
  simp [stepRecord, hbad]

/-- **Indeterminate reconciliation safety:** Reconciling an `indeterminate` effect NEVER
    increments the external dispatch count. -/
theorem reconcile_never_redispatches (r : KeyRecord) (k : Nat) (succ : Bool) :
    (stepRecord r (.reconcileIndeterminate k succ)).dispatches = r.dispatches := by
  cases hp : r.phase with
  | indeterminate => cases succ <;> simp [stepRecord, hp]
  | absent | prepared _ _ | committed | observed | verified | cancelled | failed =>
      simp [stepRecord, hp]

/-- **Cross-key isolation:** Events for key `k1` never mutate key `k2 ≠ k1`. -/
theorem cross_key_isolation (s : CoordState) (ev : CoordEvent) (k : Nat)
    (hne : k ≠ eventKey ev) :
    step s ev k = s k := by
  simp [step, hne]

#print axioms formal003_at_most_one_committed_alert_effect
#print axioms cancelled_stays_zero_dispatches
#print axioms reconcile_never_redispatches

end Fss.Formal003
