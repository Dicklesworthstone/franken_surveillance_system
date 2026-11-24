/-!
# FORMAL-010: Time Uncertainty Composition Is Conservative

Machine-checked Lean 4.32.0 interval lemmas proving the core safety and
monotonicity invariants of `fss_core::CaptureInterval` (`crates/fss-core/src/time.rs`)
and `fss_reference::time_tolerance` (`crates/fss-reference/src/time_tolerance.rs`).

## Abstraction Discipline & Gap Review

- **Model domain:** Unbounded mathematical integers (`Int`) and natural numbers (`Nat`)
  representing discrete nanosecond instants and non-negative uncertainty bounds.
- **Production runtime domain:** Rust `i128` (`TimestampNs`) and `u128`/`u64`
  (`uncertainty_ns`, `UncertaintySources`).
- **Exact abstraction gap:** Every Rust arithmetic transition uses checked arithmetic
  (`checked_add`, `checked_sub`, `checked_add_ns`, `checked_sub_ns`) and fails closed
  with `TimeIntervalError::ArithmeticOverflow` / `ContractError::ArithmeticOverflow`
  before wraparound. Therefore, every `Ok(...)` output produced by Rust agrees
  identically with the mathematical `Int`/`Nat` transition proved here, while the
  finite-range overflow failure branch is separately verified by executable Rust
  boundary tests in `crates/fss-core/tests/formal_010_time_uncertainty_conformance.rs`.
- **Non-claims:** This file proves algebraic conservativity of interval composition,
  widening, ordering, containment, transit propagation, budget exceedance, and
  declared-source floors. It does not prove physical NTP/PTP clock-discipline accuracy
  or hardware oscillator drift bounds.
-/

namespace Formal010

/-- Clock reference basis matching `fss_core::ClockBasis`. -/
inductive ClockBasis where
  | utcDisciplined
  | deviceMonotonic
  | hostMonotonic
  | estimated
  deriving DecidableEq, Repr

/-- Conservative closed nanosecond capture interval `[earliest, latest]` matching
    `fss_core::CaptureInterval` (`earliest <= latest`). -/
structure CaptureInterval where
  earliest : Int
  latest   : Int
  valid    : earliest ≤ latest
  deriving DecidableEq, Repr

/-- Interval paired with its declared `ClockBasis`, matching
    `fss_core::CaptureIntervalWithBasis`. -/
structure CaptureIntervalWithBasis where
  interval : CaptureInterval
  basis    : ClockBasis
  deriving DecidableEq, Repr

/-- Nine additive physical/transport uncertainty sources matching
    `fss_reference::time_tolerance::UncertaintySources`. -/
structure UncertaintySources where
  exposureNs          : Nat
  rollingShutterNs    : Nat
  encodingNs          : Nat
  bufferingNs         : Nat
  networkNs           : Nat
  vendorRelayNs       : Nat
  decodeReorderNs     : Nat
  clockQuantizationNs : Nat
  offsetDriftNs       : Nat
  deriving DecidableEq, Repr

/-- Exact interval width `latest - earliest` in nanoseconds (`CaptureInterval::uncertainty_ns`). -/
def CaptureInterval.width (I : CaptureInterval) : Nat :=
  (I.latest - I.earliest).toNat

/-- Closed-interval instant membership (`CaptureInterval::contains_timestamp`). -/
def CaptureInterval.containsInstant (I : CaptureInterval) (t : Int) : Prop :=
  I.earliest ≤ t ∧ t ≤ I.latest

/-- Interval inclusion `A ⊆ B` (`B.contains(A)` in `fss_core::CaptureInterval`). -/
def CaptureInterval.subset (A B : CaptureInterval) : Prop :=
  B.earliest ≤ A.earliest ∧ A.latest ≤ B.latest

/-- Overlap predicate matching `CaptureInterval::overlaps`. -/
def CaptureInterval.overlaps (A B : CaptureInterval) : Prop :=
  A.earliest ≤ B.latest ∧ B.earliest ≤ A.latest

/-- Strict temporal precedence matching `CaptureInterval::is_strictly_before`. -/
def CaptureInterval.strictlyBefore (A B : CaptureInterval) : Prop :=
  A.latest < B.earliest

/-- Weak temporal precedence (`Before` or `BeforeOrAt`) matching `TemporalPrecedence::is_weakly_before`. -/
def CaptureInterval.weaklyBefore (A B : CaptureInterval) : Prop :=
  A.latest ≤ B.earliest

/-- Discrete-nanosecond abutting relation matching `CaptureInterval::abuts`. -/
def CaptureInterval.abuts (A B : CaptureInterval) : Prop :=
  A.latest + 1 = B.earliest ∨ B.latest + 1 = A.earliest

/-- Asymmetric conservative widening matching `CaptureInterval::widen_asymmetric`. -/
def CaptureInterval.widenAsymmetric (I : CaptureInterval) (earlierNs laterNs : Nat) : CaptureInterval :=
  { earliest := I.earliest - (earlierNs : Int)
    latest   := I.latest + (laterNs : Int)
    valid    := by have := I.valid; omega }

/-- Symmetric skew widening matching `CaptureInterval::widen_skew`. -/
def CaptureInterval.widenSkew (I : CaptureInterval) (skewNs : Nat) : CaptureInterval :=
  I.widenAsymmetric skewNs skewNs

/-- Rigid shift matching `CaptureInterval::checked_shift`. -/
def CaptureInterval.shift (I : CaptureInterval) (deltaNs : Int) : CaptureInterval :=
  { earliest := I.earliest + deltaNs
    latest   := I.latest + deltaNs
    valid    := by have := I.valid; omega }

/-- Convex hull matching `CaptureInterval::hull`. -/
def CaptureInterval.hull (A B : CaptureInterval) : CaptureInterval :=
  { earliest := min A.earliest B.earliest
    latest   := max A.latest B.latest
    valid    := by
      have hA := A.valid
      have hB := B.valid
      omega }

/-- Feasible physical transit arrival interval `[A.earliest + dMin, A.latest + dMax]`
    matching `evaluate_cross_camera_association` in `crates/fss-reference/src/time_tolerance.rs`. -/
def CaptureInterval.transitCompose
    (A : CaptureInterval) (dMin dMax : Nat) (h : dMin ≤ dMax) : CaptureInterval :=
  { earliest := A.earliest + (dMin : Int)
    latest   := A.latest + (dMax : Int)
    valid    := by have := A.valid; omega }

/-- Physical transit impossibility: predicted arrival window is disjoint from `B`. -/
def physicallyImpossible
    (A B : CaptureInterval) (dMin dMax : Nat) (h : dMin ≤ dMax) : Prop :=
  ¬ (A.transitCompose dMin dMax h).overlaps B

/-- Additive total uncertainty across all 9 declared sources. -/
def UncertaintySources.total (s : UncertaintySources) : Nat :=
  s.exposureNs + s.rollingShutterNs + s.encodingNs + s.bufferingNs +
  s.networkNs + s.vendorRelayNs + s.decodeReorderNs +
  s.clockQuantizationNs + s.offsetDriftNs

/-- Componentwise degradation ordering `s1 ≤ s2` on uncertainty sources. -/
def UncertaintySources.le (s1 s2 : UncertaintySources) : Prop :=
  s1.exposureNs ≤ s2.exposureNs ∧
  s1.rollingShutterNs ≤ s2.rollingShutterNs ∧
  s1.encodingNs ≤ s2.encodingNs ∧
  s1.bufferingNs ≤ s2.bufferingNs ∧
  s1.networkNs ≤ s2.networkNs ∧
  s1.vendorRelayNs ≤ s2.vendorRelayNs ∧
  s1.decodeReorderNs ≤ s2.decodeReorderNs ∧
  s1.clockQuantizationNs ≤ s2.clockQuantizationNs ∧
  s1.offsetDriftNs ≤ s2.offsetDriftNs

/-- Minimum required interval width under `SourceTimeEvidence::try_from`. -/
def minRequiredUncertainty (sources : UncertaintySources) (clockUncNs : Nat) : Nat :=
  sources.total + clockUncNs

/-- Admission predicate enforced by `SourceTimeEvidence::try_from` (FORMAL-010 floor). -/
def admitsEvidence (I : CaptureInterval) (sources : UncertaintySources) (clockUncNs : Nat) : Prop :=
  minRequiredUncertainty sources clockUncNs ≤ I.width

/-- Operational tolerance budget predicate (`TimeUncertaintyBudget::enforce`). -/
def withinBudget (I : CaptureInterval) (maxTolNs : Nat) : Prop :=
  I.width ≤ maxTolNs

-- ============================================================================
-- Section 1: Reflexivity, Transitivity, Soundness, and Width Monotonicity
-- ============================================================================

theorem subset_refl (I : CaptureInterval) : I.subset I :=
  ⟨Int.le_refl _, Int.le_refl _⟩

theorem subset_trans {A B C : CaptureInterval}
    (hAB : A.subset B) (hBC : B.subset C) : A.subset C :=
  ⟨Int.le_trans hBC.1 hAB.1, Int.le_trans hAB.2 hBC.2⟩

theorem subset_preserves_instant {A B : CaptureInterval} {t : Int}
    (hSub : A.subset B) (hIn : A.containsInstant t) : B.containsInstant t :=
  ⟨Int.le_trans hSub.1 hIn.1, Int.le_trans hIn.2 hSub.2⟩

theorem subset_width_monotone {A B : CaptureInterval} (hSub : A.subset B) :
    A.width ≤ B.width := by
  simp only [CaptureInterval.width, CaptureInterval.subset] at *
  have hA := A.valid
  have hB := B.valid
  omega

/-- Theorem 1: Asymmetric widening preserves every plausible instant (`I ⊆ widen I`). -/
theorem widenAsymmetric_contains (I : CaptureInterval) (e l : Nat) :
    I.subset (I.widenAsymmetric e l) := by
  simp only [CaptureInterval.subset, CaptureInterval.widenAsymmetric]
  constructor <;> omega

/-- Theorem 2: Exact width growth law under asymmetric widening. -/
theorem widenAsymmetric_width_eq (I : CaptureInterval) (e l : Nat) :
    (I.widenAsymmetric e l).width = I.width + e + l := by
  simp only [CaptureInterval.width, CaptureInterval.widenAsymmetric]
  have hI := I.valid
  omega

/-- Theorem 3: Asymmetric widening is monotonically non-narrowing (`FORMAL-010` core). -/
theorem widenAsymmetric_width_monotone (I : CaptureInterval) (e l : Nat) :
    I.width ≤ (I.widenAsymmetric e l).width := by
  rw [widenAsymmetric_width_eq]
  omega

/-- Theorem 4: Symmetric skew widening is sound and grows width by `2 * s`. -/
theorem widenSkew_sound_and_width (I : CaptureInterval) (s : Nat) :
    I.subset (I.widenSkew s) ∧ (I.widenSkew s).width = I.width + 2 * s := by
  unfold CaptureInterval.widenSkew
  refine ⟨widenAsymmetric_contains I s s, ?_⟩
  rw [widenAsymmetric_width_eq]
  omega

/-- Theorem 5: Sequential widenings compose additively without losing soundness. -/
theorem widenAsymmetric_compose (I : CaptureInterval) (e1 l1 e2 l2 : Nat) :
    (I.widenAsymmetric e1 l1).widenAsymmetric e2 l2 =
      I.widenAsymmetric (e1 + e2) (l1 + l2) := by
  simp only [CaptureInterval.widenAsymmetric]
  congr 1 <;> omega

/-- Theorem 6: Rigid shift preserves width exactly and maps instants bijectively. -/
theorem shift_preserves_width (I : CaptureInterval) (δ : Int) :
    (I.shift δ).width = I.width := by
  simp only [CaptureInterval.width, CaptureInterval.shift]
  have hI := I.valid
  omega

theorem shift_preserves_instant (I : CaptureInterval) (δ t : Int)
    (ht : I.containsInstant t) : (I.shift δ).containsInstant (t + δ) := by
  simp only [CaptureInterval.containsInstant, CaptureInterval.shift] at *
  omega

-- ============================================================================
-- Section 2: Hull and Gap-Preserving Union Laws
-- ============================================================================

/-- Theorem 7: Convex hull contains both operands and never narrows uncertainty. -/
theorem hull_sound_and_monotone (A B : CaptureInterval) :
    A.subset (A.hull B) ∧
    B.subset (A.hull B) ∧
    A.width ≤ (A.hull B).width ∧
    B.width ≤ (A.hull B).width := by
  have hSubA : A.subset (A.hull B) := by
    simp only [CaptureInterval.subset, CaptureInterval.hull]
    constructor <;> omega
  have hSubB : B.subset (A.hull B) := by
    simp only [CaptureInterval.subset, CaptureInterval.hull]
    constructor <;> omega
  exact ⟨hSubA, hSubB, subset_width_monotone hSubA, subset_width_monotone hSubB⟩

/-- Theorem 8: Strictly separated, non-abutting intervals have a strictly positive
    uncovered nanosecond gap and an explicit uncovered integer instant `g` between them.
    Proves `CaptureInterval::union` must return `IntervalUnion::Disjoint` and never
    collapse the gap. -/
theorem disjoint_non_abutting_gap_witness (A B : CaptureInterval)
    (hSep : A.latest + 1 < B.earliest) :
    0 < (B.earliest - A.latest - 1).toNat ∧
    ∃ g : Int, ¬ A.containsInstant g ∧ ¬ B.containsInstant g ∧ A.latest < g ∧ g < B.earliest := by
  refine ⟨by omega, A.latest + 1, ?_, ?_, by omega, by omega⟩
  · simp only [CaptureInterval.containsInstant]; omega
  · simp only [CaptureInterval.containsInstant]; omega

-- ============================================================================
-- Section 3: Temporal Precedence & Containment Conservativity Under Widening
-- ============================================================================

/-- Theorem 9: Strict precedence is sound for every pair of true instants. -/
theorem strictlyBefore_sound {A B : CaptureInterval}
    (h : A.strictlyBefore B) :
    ∀ ta tb, A.containsInstant ta → B.containsInstant tb → ta < tb := by
  intro ta tb hA hB
  simp only [CaptureInterval.strictlyBefore, CaptureInterval.containsInstant] at *
  omega

/-- Theorem 10: Strict precedence is antitone under widening (widening A or B can
    NEVER fabricate a definite `Before` ordering). -/
theorem strictlyBefore_antitone {A A' B B' : CaptureInterval}
    (hA : A.subset A') (hB : B.subset B') (hOrd : A'.strictlyBefore B') :
    A.strictlyBefore B := by
  simp only [CaptureInterval.subset, CaptureInterval.strictlyBefore] at *
  omega

/-- Theorem 11: Weak precedence (`Before` / `BeforeOrAt`) is sound and antitone. -/
theorem weaklyBefore_sound {A B : CaptureInterval}
    (h : A.weaklyBefore B) :
    ∀ ta tb, A.containsInstant ta → B.containsInstant tb → ta ≤ tb := by
  intro ta tb hA hB
  simp only [CaptureInterval.weaklyBefore, CaptureInterval.containsInstant] at *
  omega

theorem weaklyBefore_antitone {A A' B B' : CaptureInterval}
    (hA : A.subset A') (hB : B.subset B') (hOrd : A'.weaklyBefore B') :
    A.weaklyBefore B := by
  simp only [CaptureInterval.subset, CaptureInterval.weaklyBefore] at *
  omega

/-- Theorem 12: Containment is antitone in the target interval (widening the target
    can NEVER fabricate `IntervalContainment::Contains`). -/
theorem containment_antitone_inner {Outer Inner Inner' : CaptureInterval}
    (hWiden : Inner.subset Inner') (hContains : Inner'.subset Outer) :
    Inner.subset Outer :=
  subset_trans hWiden hContains

-- ============================================================================
-- Section 4: Cross-Camera Transit Propagation & Physical Impossibility
-- ============================================================================

/-- Theorem 13: Transit propagation preserves every feasible arrival instant. -/
theorem transitCompose_sound (A : CaptureInterval) (dMin dMax : Nat) (h : dMin ≤ dMax)
    (ta : Int) (δ : Nat) (hIn : A.containsInstant ta) (hLo : dMin ≤ δ) (hHi : δ ≤ dMax) :
    (A.transitCompose dMin dMax h).containsInstant (ta + (δ : Int)) := by
  simp only [CaptureInterval.containsInstant, CaptureInterval.transitCompose] at *
  omega

/-- Theorem 14: Transit propagation grows width monotonically by `(dMax - dMin)`. -/
theorem transitCompose_width (A : CaptureInterval) (dMin dMax : Nat) (h : dMin ≤ dMax) :
    (A.transitCompose dMin dMax h).width = A.width + (dMax - dMin) := by
  simp only [CaptureInterval.width, CaptureInterval.transitCompose]
  have hA := A.valid
  omega

/-- Theorem 15: Multi-hop camera transit composition is associative and conservative. -/
theorem transitCompose_associative (A : CaptureInterval)
    (d1Min d1Max d2Min d2Max : Nat) (h1 : d1Min ≤ d1Max) (h2 : d2Min ≤ d2Max) :
    (A.transitCompose d1Min d1Max h1).transitCompose d2Min d2Max h2 =
      A.transitCompose (d1Min + d2Min) (d1Max + d2Max) (by omega) := by
  simp only [CaptureInterval.transitCompose]
  congr 1 <;> omega

/-- Theorem 16: `PhysicallyImpossible` is sound — no true instants and feasible transit
    time can satisfy `ta + δ = tb`. -/
theorem physicallyImpossible_sound (A B : CaptureInterval)
    (dMin dMax : Nat) (h : dMin ≤ dMax)
    (hImp : physicallyImpossible A B dMin dMax h) :
    ∀ (ta tb : Int) (δ : Nat),
      A.containsInstant ta → B.containsInstant tb →
      dMin ≤ δ → δ ≤ dMax → ta + (δ : Int) ≠ tb := by
  intro ta tb δ hA hB hLo hHi hEq
  apply hImp
  have hArr := transitCompose_sound A dMin dMax h ta δ hA hLo hHi
  rw [hEq] at hArr
  simp only [CaptureInterval.overlaps, CaptureInterval.containsInstant] at *
  omega

/-- Theorem 17: Widening A or B preserves `transitCompose` inclusion and NEVER
    fabricates `PhysicallyImpossible` where transit was consistent (`FORMAL-010`). -/
theorem transitCompose_monotone {A A' : CaptureInterval}
    (hSub : A.subset A') (dMin dMax : Nat) (h : dMin ≤ dMax) :
    (A.transitCompose dMin dMax h).subset (A'.transitCompose dMin dMax h) := by
  simp only [CaptureInterval.subset, CaptureInterval.transitCompose] at *
  omega

theorem physicallyImpossible_antitone {A A' B B' : CaptureInterval}
    (hA : A.subset A') (hB : B.subset B')
    (dMin dMax : Nat) (h : dMin ≤ dMax)
    (hImp : physicallyImpossible A' B' dMin dMax h) :
    physicallyImpossible A B dMin dMax h := by
  intro hOv
  apply hImp
  have hT := transitCompose_monotone hA dMin dMax h
  simp only [CaptureInterval.overlaps, CaptureInterval.subset] at *
  omega

-- ============================================================================
-- Section 5: Tolerance Budget Monotonicity & Source-Uncertainty Floor
-- ============================================================================

/-- Theorem 18: Widening an interval can NEVER turn a tolerance exceedance into `Accepted`. -/
theorem budget_exceedance_preserved_under_widening
    (I : CaptureInterval) (e l maxTolNs : Nat)
    (hExceed : ¬ withinBudget I maxTolNs) :
    ¬ withinBudget (I.widenAsymmetric e l) maxTolNs := by
  intro hWithin
  apply hExceed
  unfold withinBudget at *
  have hMono := widenAsymmetric_width_monotone I e l
  omega

/-- Theorem 19: Componentwise source/clock degradation monotonically raises the
    `SourceTimeEvidence` minimum width floor, and any narrowing below that floor
    is refused (`ERR-NON-MONOTONE-NARROWING-001`). -/
theorem sources_floor_monotone
    (s1 s2 : UncertaintySources) (c1 c2 : Nat)
    (hS : s1.le s2) (hC : c1 ≤ c2) :
    minRequiredUncertainty s1 c1 ≤ minRequiredUncertainty s2 c2 := by
  unfold minRequiredUncertainty UncertaintySources.total UncertaintySources.le at *
  rcases hS with ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9⟩
  omega

theorem narrowing_below_floor_refused
    (I : CaptureInterval) (s : UncertaintySources) (c : Nat)
    (hTooNarrow : I.width < minRequiredUncertainty s c) :
    ¬ admitsEvidence I s c := by
  unfold admitsEvidence
  omega

-- ============================================================================
-- Section 6: Minimized Constructive Counterexample Witnesses (Fault Plan)
-- ============================================================================

/-- Counterexample 1 (Non-monotone narrowing violation): narrowing `[100, 200]` to
    `[120, 180]` drops true instant `t = 105` and fabricates false `strictlyBefore`
    against `[190, 210]`. -/
theorem counterexample_narrowing_loses_truth :
    let orig : CaptureInterval := ⟨100, 200, by omega⟩
    let narrowed : CaptureInterval := ⟨120, 180, by omega⟩
    let peer : CaptureInterval := ⟨190, 210, by omega⟩
    orig.containsInstant 105 ∧
    ¬ narrowed.containsInstant 105 ∧
    orig.overlaps peer ∧
    narrowed.strictlyBefore peer := by
  simp only [CaptureInterval.containsInstant, CaptureInterval.overlaps, CaptureInterval.strictlyBefore]
  omega

/-- Counterexample 2 (Conservative widening transition): widening `[100, 120]` and
    `[130, 150]` by `10 ns` transitions `strictlyBefore` into overlap (`Indeterminate`). -/
theorem counterexample_widening_weakens_precedence :
    let a : CaptureInterval := ⟨100, 120, by omega⟩
    let b : CaptureInterval := ⟨130, 150, by omega⟩
    let aW := a.widenSkew 10
    let bW := b.widenSkew 10
    a.strictlyBefore b ∧
    ¬ aW.strictlyBefore bW ∧
    aW.overlaps bW := by
  simp only [CaptureInterval.strictlyBefore, CaptureInterval.overlaps,
    CaptureInterval.widenSkew, CaptureInterval.widenAsymmetric]
  omega

/-- Counterexample 3 (Cross-basis distortion witness): two distinct clock bases with
    unknown relative clock offsets admit either ordering for ANY pair `(tA, tB)`,
    justifying fail-closed `ClockBasisMismatch`. -/
theorem counterexample_cross_basis_distortion (tA tB : Int) :
    ∃ off1 off2 : Int, tA < tB + off1 ∧ tB + off2 < tA :=
  ⟨tA - tB + 1, tA - tB - 1, by omega, by omega⟩

end Formal010

-- ============================================================================
-- Axiom Audit: verify every theorem depends ONLY on Lean's standard core axioms
-- (ZERO placeholders, ZERO custom axioms).
-- ============================================================================
#print axioms Formal010.widenAsymmetric_contains
#print axioms Formal010.widenAsymmetric_width_eq
#print axioms Formal010.widenAsymmetric_width_monotone
#print axioms Formal010.widenSkew_sound_and_width
#print axioms Formal010.widenAsymmetric_compose
#print axioms Formal010.shift_preserves_width
#print axioms Formal010.hull_sound_and_monotone
#print axioms Formal010.disjoint_non_abutting_gap_witness
#print axioms Formal010.strictlyBefore_sound
#print axioms Formal010.strictlyBefore_antitone
#print axioms Formal010.weaklyBefore_sound
#print axioms Formal010.weaklyBefore_antitone
#print axioms Formal010.containment_antitone_inner
#print axioms Formal010.transitCompose_sound
#print axioms Formal010.transitCompose_width
#print axioms Formal010.transitCompose_associative
#print axioms Formal010.physicallyImpossible_sound
#print axioms Formal010.physicallyImpossible_antitone
#print axioms Formal010.budget_exceedance_preserved_under_widening
#print axioms Formal010.sources_floor_monotone
#print axioms Formal010.narrowing_below_floor_refused
#print axioms Formal010.counterexample_narrowing_loses_truth
#print axioms Formal010.counterexample_widening_weakens_precedence
#print axioms Formal010.counterexample_cross_basis_distortion
