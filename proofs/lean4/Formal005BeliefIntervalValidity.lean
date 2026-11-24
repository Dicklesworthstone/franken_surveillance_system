/-
  FORMAL-005 — Event belief intervals remain valid under evidence fusion rules
  (bead `fss-x4a.1.23.5`)
  ============================================================================

  Unbounded machine-checked Lean 4.32.0 proofs covering BOTH:
    1. Fixed-point micro-probability `BeliefInterval` (`crates/fss-core/src/belief.rs`):
       validity (`0 <= lower <= upper <= 1_000_000`), vacuous identity, convex hull
       preservation, idempotence, non-inflation, exact intersection soundness, and
       disjoint-interval contradiction necessity (no silent clamping).
    2. Integer milliban `LlrInterval` & common-cause hull-cluster sequential evidence
       fusion (`crates/fss-fusion/src/{lib,model,decide}.rs`):
       interval-sum validity & soundness across arbitrary cluster lists, common-cause
       hull idempotence (duplicate/dependent observations NEVER double-count or inflate
       the robust lower bound), missing/uncalibrated evidence neutrality, `INV-005`
       coverage-gap anti-rejection safety, and constructive negative controls proving
       naive summation double-counts dependent evidence.

  Toolchain: Lean 4 (`leanprover/lean4:v4.32.0`, standard `Init` library only;
  zero external dependencies, zero `sorryAx`, zero custom axioms).

  Explicit abstraction gap (honest scope boundary):
    - Rust enforces finite `u64`/`i64` bounds (`MAX_ABS_LLR`, `MAX_EVIDENCE`,
      `MAX_DOMAINS_PER_ITEM`) and outward-rounded lookup tables for milliban -> probability
      display conversion; this Lean model uses unbounded `Int`/`Nat` for exact log-odds
      algebra and `0..=1_000_000` for micro-probabilities.
-/

namespace Formal005BeliefIntervalValidity

/-- Micro-probability denominator matching `fss_core::belief::MICRO_DENOMINATOR`. -/
def MICRO_DENOM : Nat := 1000000

/-- Valid fixed-point micro-probability belief interval `[lower, upper] ⊆ [0, 1_000_000]`
    matching `fss_core::belief::BeliefInterval`. -/
structure BeliefInterval where
  lower : Nat
  upper : Nat
  valid : lower ≤ upper
  bound : upper ≤ MICRO_DENOM
  deriving DecidableEq, Repr

/-- Membership of an exact micro-probability `p` inside `BeliefInterval`. -/
def BeliefInterval.contains (b : BeliefInterval) (p : Nat) : Prop :=
  b.lower ≤ p ∧ p ≤ b.upper

/-- Vacuous ignorance interval `[0, 1_000_000]`. -/
def BeliefInterval.vacuous : BeliefInterval where
  lower := 0
  upper := MICRO_DENOM
  valid := by decide
  bound := by decide

/-- Convex hull of two belief intervals (`[min l1 l2, max u1 u2]`). -/
def BeliefInterval.hull (a b : BeliefInterval) : BeliefInterval where
  lower := min a.lower b.lower
  upper := max a.upper b.upper
  valid := by have := a.valid; have := b.valid; omega
  bound := by have := a.bound; have := b.bound; omega

/-- Checked intersection of two belief intervals; returns `none` (contradiction!) when disjoint. -/
def BeliefInterval.intersect (a b : BeliefInterval) : Option BeliefInterval :=
  let lo := max a.lower b.lower
  let hi := min a.upper b.upper
  if h : lo ≤ hi then
    some { lower := lo, upper := hi, valid := h, bound := by have := a.bound; have := b.bound; omega }
  else
    none

/-- Disjointness predicate (contradiction condition). -/
def BeliefInterval.disjoint (a b : BeliefInterval) : Prop :=
  a.upper < b.lower ∨ b.upper < a.lower

/-! ## Part 1: `BeliefInterval` Soundness & Contradiction Theorems -/

theorem vacuous_contains_all (p : Nat) (hp : p ≤ MICRO_DENOM) :
    BeliefInterval.vacuous.contains p := by
  simp [BeliefInterval.contains, BeliefInterval.vacuous]
  exact hp

theorem belief_hull_idempotent (a : BeliefInterval) :
    BeliefInterval.hull a a = a := by
  cases a
  simp [BeliefInterval.hull]

theorem belief_hull_commutative (a b : BeliefInterval) :
    BeliefInterval.hull a b = BeliefInterval.hull b a := by
  cases a; cases b
  simp [BeliefInterval.hull, Nat.min_comm, Nat.max_comm]

theorem belief_hull_contains_left (a b : BeliefInterval) (p : Nat) (h : a.contains p) :
    (BeliefInterval.hull a b).contains p := by
  simp [BeliefInterval.contains, BeliefInterval.hull] at h ⊢
  omega

theorem belief_hull_contains_right (a b : BeliefInterval) (p : Nat) (h : b.contains p) :
    (BeliefInterval.hull a b).contains p := by
  simp [BeliefInterval.contains, BeliefInterval.hull] at h ⊢
  omega

theorem belief_hull_never_inflates_lower (a b : BeliefInterval) :
    (BeliefInterval.hull a b).lower ≤ a.lower ∧ (BeliefInterval.hull a b).lower ≤ b.lower := by
  simp [BeliefInterval.hull]
  omega

theorem belief_intersect_sound (a b c : BeliefInterval)
    (h : BeliefInterval.intersect a b = some c) (p : Nat) :
    c.contains p ↔ (a.contains p ∧ b.contains p) := by
  unfold BeliefInterval.intersect at h
  dsimp only at h
  split at h
  · injection h with hEq
    subst hEq
    simp [BeliefInterval.contains]
    omega
  · cases h

theorem belief_disjoint_refuses_intersection (a b : BeliefInterval)
    (hDisj : BeliefInterval.disjoint a b) :
    BeliefInterval.intersect a b = none := by
  unfold BeliefInterval.intersect
  dsimp only
  split
  · rename_i hle
    rcases hDisj with h1 | h2 <;> omega
  · rfl

/-! ## Part 2: Exact Integer Milliban `LlrInterval` & Common-Cause Hull-Cluster Fusion -/

/-- Exact integer milliban log-likelihood-ratio interval `[lower, upper]` matching
    `fss_fusion::LlrInterval`. -/
structure LlrInterval where
  lower : Int
  upper : Int
  valid : lower ≤ upper
  deriving DecidableEq, Repr

/-- Membership of a true log-odds/LLR value `x` in `LlrInterval`. -/
def LlrInterval.contains (i : LlrInterval) (x : Int) : Prop :=
  i.lower ≤ x ∧ x ≤ i.upper

/-- Neutral zero-evidence interval `[0, 0]` (missing / not-observable / redacted / uncalibrated). -/
def LlrInterval.neutral : LlrInterval where
  lower := 0
  upper := 0
  valid := by decide

/-- Independent cluster interval sum matching `fss-fusion`'s posterior log-odds sum. -/
def LlrInterval.add (a b : LlrInterval) : LlrInterval where
  lower := a.lower + b.lower
  upper := a.upper + b.upper
  valid := by have := a.valid; have := b.valid; omega

/-- Common-cause dependency-cluster hull (`[min l1 l2, max u1 u2]`) matching `fss-fusion`. -/
def LlrInterval.hull (a b : LlrInterval) : LlrInterval where
  lower := min a.lower b.lower
  upper := max a.upper b.upper
  valid := by have := a.valid; have := b.valid; omega

/-- Fold hull over a non-empty common-cause dependency cluster. -/
def clusterHull (head : LlrInterval) (tail : List LlrInterval) : LlrInterval :=
  tail.foldl LlrInterval.hull head

/-- Fuse a prior log-odds interval with an arbitrary list of independent cluster intervals. -/
def fuseIndependentClusters (prior : LlrInterval) (clusters : List LlrInterval) : LlrInterval :=
  clusters.foldl LlrInterval.add prior

theorem llr_add_sound (a b : LlrInterval) (x y : Int)
    (hx : a.contains x) (hy : b.contains y) :
    (LlrInterval.add a b).contains (x + y) := by
  simp [LlrInterval.contains, LlrInterval.add] at hx hy ⊢
  omega

theorem llr_add_neutral_right (a : LlrInterval) :
    LlrInterval.add a LlrInterval.neutral = a := by
  cases a
  simp [LlrInterval.add, LlrInterval.neutral]

theorem llr_hull_idempotent (a : LlrInterval) :
    LlrInterval.hull a a = a := by
  cases a
  simp [LlrInterval.hull]

theorem llr_hull_never_inflates_lower (a b : LlrInterval) :
    (LlrInterval.hull a b).lower ≤ a.lower ∧ (LlrInterval.hull a b).lower ≤ b.lower := by
  simp [LlrInterval.hull]
  omega

/-- Repeating the exact same observation `n` times in one common-cause cluster yields the exact
    same interval — ZERO double counting! -/
theorem duplicate_cluster_zero_double_count (a : LlrInterval) (n : Nat) :
    clusterHull a (List.replicate n a) = a := by
  unfold clusterHull
  induction n with
  | zero => rfl
  | succ k ih =>
    simp [List.replicate_succ, List.foldl_cons, llr_hull_idempotent]
    exact ih

/-- Adding ANY additional dependent observations to a common-cause cluster NEVER raises its
    robust lower bound above the first observation's lower bound. -/
theorem clusterHull_never_raises_lower (head : LlrInterval) (tail : List LlrInterval) :
    (clusterHull head tail).lower ≤ head.lower := by
  unfold clusterHull
  induction tail generalizing head with
  | nil => simp
  | cons x xs ih =>
    simp only [List.foldl_cons]
    have h1 : (xs.foldl LlrInterval.hull (LlrInterval.hull head x)).lower ≤ (LlrInterval.hull head x).lower :=
      ih (LlrInterval.hull head x)
    have h2 : (LlrInterval.hull head x).lower ≤ head.lower :=
      (llr_hull_never_inflates_lower head x).1
    omega

/-- Posterior fusion over any arbitrary list of independent clusters always preserves interval
    validity (`lower ≤ upper`) and exact additive soundness. -/
theorem fuseIndependentClusters_valid (prior : LlrInterval) (clusters : List LlrInterval) :
    (fuseIndependentClusters prior clusters).lower ≤ (fuseIndependentClusters prior clusters).upper :=
  (fuseIndependentClusters prior clusters).valid

theorem fuseIndependentClusters_sound (prior : LlrInterval) (clusters : List LlrInterval)
    (p : Int) (xs : List Int)
    (hp : prior.contains p)
    (hlen : clusters.length = xs.length)
    (hmem : ∀ i (hc : i < clusters.length) (hx : i < xs.length),
      (clusters[i]'hc).contains (xs[i]'hx)) :
    (fuseIndependentClusters prior clusters).contains (xs.foldl (· + ·) p) := by
  unfold fuseIndependentClusters
  induction clusters generalizing prior p xs with
  | nil =>
    cases xs with
    | nil => simpa using hp
    | cons _ _ => simp at hlen
  | cons c cs ih =>
    cases xs with
    | nil => simp at hlen
    | cons x xs' =>
      simp only [List.foldl_cons]
      have hc0 : c.contains x := hmem 0 (by simp) (by simp)
      have hnext : (LlrInterval.add prior c).contains (p + x) := llr_add_sound prior c p x hp hc0
      apply ih (LlrInterval.add prior c) (p + x) xs' hnext (by simpa using hlen)
      intro i hci hxi
      exact hmem (i + 1) (by simpa using Nat.succ_lt_succ hci) (by simpa using Nat.succ_lt_succ hxi)

/-! ## Part 3: `INV-005` Coverage Gap Anti-Rejection Theorem -/

/-- Simplified fusion decision outcomes mirroring `fss_fusion::FusionOutcome`. -/
inductive DecisionOutcome where
  | alert
  | retain
  | wait
  | reject
  | indeterminate
  deriving DecidableEq, Repr

/-- Decision rule enforcing `INV-005`: rejection requires `coverageGap = false`,
    `usableClusters >= 1`, `missingOrUncalibrated = false`, and `posterior.upper <= rejectThreshold`. -/
def decideOutcome (posterior : LlrInterval) (usableClusters : Nat)
    (coverageGap missingOrUncalibrated : Bool)
    (alertThreshold rejectThreshold : Int) : DecisionOutcome :=
  if alertThreshold ≤ posterior.lower then
    DecisionOutcome.alert
  else if !coverageGap && !missingOrUncalibrated && usableClusters ≥ 1 && posterior.upper ≤ rejectThreshold then
    DecisionOutcome.reject
  else if coverageGap || missingOrUncalibrated then
    DecisionOutcome.indeterminate
  else
    DecisionOutcome.retain

/-- `INV-005`: A coverage gap NEVER allows a low posterior to become `DecisionOutcome.reject`. -/
theorem coverage_gap_never_rejects (posterior : LlrInterval) (usableClusters : Nat)
    (missingOrUncalibrated : Bool) (alertThreshold rejectThreshold : Int) :
    decideOutcome posterior usableClusters true missingOrUncalibrated alertThreshold rejectThreshold
      ≠ DecisionOutcome.reject := by
  unfold decideOutcome
  split <;> simp

/-- Missing or uncalibrated observations NEVER allow `DecisionOutcome.reject`. -/
theorem uncalibrated_or_missing_never_rejects (posterior : LlrInterval) (usableClusters : Nat)
    (coverageGap : Bool) (alertThreshold rejectThreshold : Int) :
    decideOutcome posterior usableClusters coverageGap true alertThreshold rejectThreshold
      ≠ DecisionOutcome.reject := by
  unfold decideOutcome
  cases coverageGap <;> split <;> simp

/-! ## Part 4: Constructive Negative Control Counterexample -/

/-- Constructive counterexample proving that naively summing two copies of a dependent
    observation (`[500, 700]`) inflates the lower bound to `1000 > 500`, whereas common-cause
    hulling keeps the lower bound strictly at `500`. -/
theorem negative_control_naive_sum_double_counts_dependent_evidence :
    ∃ a : LlrInterval,
      (LlrInterval.add a a).lower > a.lower
      ∧ (LlrInterval.hull a a).lower = a.lower := by
  let obs : LlrInterval := { lower := 500, upper := 700, valid := by decide }
  refine ⟨obs, ?_, ?_⟩
  · simp [obs, LlrInterval.add]
  · simp [obs, LlrInterval.hull]

end Formal005BeliefIntervalValidity

#print axioms Formal005BeliefIntervalValidity.belief_hull_never_inflates_lower
#print axioms Formal005BeliefIntervalValidity.belief_disjoint_refuses_intersection
#print axioms Formal005BeliefIntervalValidity.duplicate_cluster_zero_double_count
#print axioms Formal005BeliefIntervalValidity.clusterHull_never_raises_lower
#print axioms Formal005BeliefIntervalValidity.fuseIndependentClusters_sound
#print axioms Formal005BeliefIntervalValidity.coverage_gap_never_rejects
#print axioms Formal005BeliefIntervalValidity.negative_control_naive_sum_double_counts_dependent_evidence
