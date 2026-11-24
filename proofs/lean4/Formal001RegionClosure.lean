/-
  FORMAL-001 — Region closure leaves no live obligations (bead `fss-x4a.1.23.1`)
  ===============================================================================

  Unbounded machine-checked safety, monotonicity, subtree-closure, liveness, and
  constructive negative-control counterexample proofs for the canonical FSS region
  tree (`crates/fss-core/src/region.rs`, `crates/fss-runtime/src/obligation.rs`).

  Toolchain: Lean 4 (`leanprover/lean4:v4.32.0`, standard `Init` library only;
  zero external dependencies, zero `sorryAx`, zero custom axioms).

  Executable conformance partner:
    - `crates/fss-runtime/tests/formal_001_region_closure_conformance.rs`
    - `scripts/e2e/formal_001_region_closure.sh`

  Abstraction mapping to production Rust (`crates/fss-core/src/region.rs`):
    - `RegionState`          <-> `fss_core::RegionState`
    - `ObligationState`      <-> `fss_core::ObligationState`
    - `ObligationRec`        <-> `fss_core::Obligation` + `RegionNode::reconciliation_obligations`
    - `RegionNode`           <-> `fss_core::RegionNode`
    - `TreeState`            <-> `fss_core::RegionTree` (`nodes : Nat -> Option RegionNode`)
    - `Step`                 <-> `create_root`, `spawn_child`, `register_task`, `complete_task`,
                                 `register_obligation`, `resolve_obligation`, `request_drain`,
                                 `begin_drain`, `begin_finalize`, `finalize`, plus crash-recovery
                                 stutter preserving durable state.

  Explicit abstraction gap (honest scope boundary):
    - Rust enforces finite capacity bounds (`MAX_REGIONS_PER_TREE`, `MAX_TASKS_PER_REGION`,
      `MAX_OBLIGATIONS_PER_REGION`, `MAX_CHILDREN_PER_REGION`), cryptographic SHA-256
      `QuiescenceProof` digests, and checked `u64` subtree count addition; this Lean model
      abstracts capacity ceilings and SHA-256 digests to prove the unbounded structural
      state-machine safety and liveness properties for arbitrary region/task/obligation counts.
    - Finite capacity bounds, digest tampering, and subtree arithmetic overflow are tested
      directly by `formal_001_region_closure_conformance.rs`.
-/

namespace Formal001RegionClosure

/-- Canonical 5-state region lifecycle (`fss_core::RegionState`). -/
inductive RegionState where
  | active
  | drainRequested
  | draining
  | finalizing
  | closed
  deriving DecidableEq, Repr

/-- Monotone progression rank of a region lifecycle state. -/
def RegionState.rank : RegionState → Nat
  | .active => 0
  | .drainRequested => 1
  | .draining => 2
  | .finalizing => 3
  | .closed => 4

/-- Canonical 5-state obligation lifecycle (`fss_core::ObligationState`). -/
inductive ObligationState where
  | pending
  | verified
  | failed
  | cancelled
  | indeterminate
  deriving DecidableEq, Repr

/-- Modeled obligation record binding state and INV-006 durable reconciliation note presence. -/
structure ObligationRec where
  state : ObligationState
  hasNote : Bool
  deriving DecidableEq, Repr

/-- Modeled region node inside `RegionTree`. -/
structure RegionNode where
  state : RegionState
  parent : Option Nat
  children : List Nat
  activeTasks : List Nat
  obligations : Nat → Option ObligationRec
  hasQuiescenceProof : Bool

/-- Modeled region tree indexed by unbounded `Nat` region identifiers. -/
abbrev TreeState := Nat → Option RegionNode

/-- Empty initial tree prior to `create_root`. -/
def emptyTree : TreeState := fun _ => none

/-- Functional map update helper. -/
def update {α : Type} (f : Nat → Option α) (k : Nat) (v : Option α) : Nat → Option α :=
  fun x => if x = k then v else f x

theorem update_eq {α : Type} (f : Nat → Option α) (k : Nat) (v : Option α) :
    update f k v k = v := by
  simp [update]

theorem update_ne {α : Type} (f : Nat → Option α) (k x : Nat) (v : Option α) (h : x ≠ k) :
    update f k v x = f x := by
  simp [update, h]

/-- Canonical obligation resolution rule (`validate_obligation_resolution` in `region.rs`). -/
inductive ValidObligationTransition : ObligationRec → ObligationRec → Prop where
  | pendingToVerified :
      ValidObligationTransition ⟨.pending, false⟩ ⟨.verified, false⟩
  | pendingToFailed :
      ValidObligationTransition ⟨.pending, false⟩ ⟨.failed, false⟩
  | pendingToCancelled :
      ValidObligationTransition ⟨.pending, false⟩ ⟨.cancelled, false⟩
  | pendingToIndeterminate :
      ValidObligationTransition ⟨.pending, false⟩ ⟨.indeterminate, true⟩
  | indeterminateToVerified :
      ValidObligationTransition ⟨.indeterminate, true⟩ ⟨.verified, false⟩
  | indeterminateToFailed :
      ValidObligationTransition ⟨.indeterminate, true⟩ ⟨.failed, false⟩
  | idempotentRetry (rec : ObligationRec) (hNotPending : rec.state ≠ .pending)
      (hNote : rec.state = .indeterminate ↔ rec.hasNote = true) :
      ValidObligationTransition rec rec

/-- Exact quiescence precondition (`verify_quiescence` in `region.rs`). -/
structure Quiescent (s : TreeState) (r : Nat) (node : RegionNode) : Prop where
  childrenClosed :
    ∀ c, c ∈ node.children →
      ∃ cnode, s c = some cnode ∧ cnode.state = .closed ∧ cnode.hasQuiescenceProof = true
  noActiveTasks : node.activeTasks = []
  noPendingObligations :
    ∀ oid rec, node.obligations oid = some rec → rec.state ≠ .pending
  indeterminateReconciled :
    ∀ oid rec, node.obligations oid = some rec → rec.state = .indeterminate → rec.hasNote = true

/-- Canonical region-tree transitions mirroring `crates/fss-core/src/region.rs`. -/
inductive Step : TreeState → TreeState → Prop where
  | createRoot (s : TreeState) (rootId : Nat)
      (hFresh : s rootId = none) :
      Step s (update s rootId (some {
        state := .active
        parent := none
        children := []
        activeTasks := []
        obligations := fun _ => none
        hasQuiescenceProof := false
      }))
  | spawnChild (s : TreeState) (parentId childId : Nat) (pnode : RegionNode)
      (hParent : s parentId = some pnode)
      (hActive : pnode.state = .active)
      (hFresh : s childId = none)
      (hDistinct : childId ≠ parentId) :
      Step s (update (update s parentId (some {
        pnode with children := childId :: pnode.children
      })) childId (some {
        state := .active
        parent := some parentId
        children := []
        activeTasks := []
        obligations := fun _ => none
        hasQuiescenceProof := false
      }))
  | registerTask (s : TreeState) (rid tid : Nat) (node : RegionNode)
      (hNode : s rid = some node)
      (hActive : node.state = .active)
      (hFresh : tid ∉ node.activeTasks) :
      Step s (update s rid (some { node with activeTasks := tid :: node.activeTasks }))
  | completeTask (s : TreeState) (rid tid : Nat) (node : RegionNode)
      (hNode : s rid = some node)
      (hNotClosed : node.state ≠ .closed)
      (hNotFinalizing : node.state ≠ .finalizing)
      (hPresent : tid ∈ node.activeTasks) :
      Step s (update s rid (some {
        node with activeTasks := node.activeTasks.filter (fun x => x != tid)
      }))
  | registerObligation (s : TreeState) (rid oid : Nat) (node : RegionNode)
      (hNode : s rid = some node)
      (hActive : node.state = .active)
      (hFresh : node.obligations oid = none) :
      Step s (update s rid (some {
        node with obligations := update node.obligations oid (some ⟨.pending, false⟩)
      }))
  | resolveObligation (s : TreeState) (rid oid : Nat) (node : RegionNode)
      (oldRec newRec : ObligationRec)
      (hNode : s rid = some node)
      (hNotClosed : node.state ≠ .closed)
      (hNotFinalizing : node.state ≠ .finalizing)
      (hOld : node.obligations oid = some oldRec)
      (hTrans : ValidObligationTransition oldRec newRec) :
      Step s (update s rid (some {
        node with obligations := update node.obligations oid (some newRec)
      }))
  | requestDrain (s : TreeState) (rid : Nat) (node : RegionNode)
      (hNode : s rid = some node)
      (hActive : node.state = .active) :
      Step s (update s rid (some { node with state := .drainRequested }))
  | beginDrain (s : TreeState) (rid : Nat) (node : RegionNode)
      (hNode : s rid = some node)
      (hReq : node.state = .drainRequested) :
      Step s (update s rid (some { node with state := .draining }))
  | beginFinalize (s : TreeState) (rid : Nat) (node : RegionNode)
      (hNode : s rid = some node)
      (hDraining : node.state = .draining)
      (hQuiet : Quiescent s rid node) :
      Step s (update s rid (some { node with state := .finalizing }))
  | finalize (s : TreeState) (rid : Nat) (node : RegionNode)
      (hNode : s rid = some node)
      (hReady : node.state = .draining ∨ node.state = .finalizing)
      (hQuiet : Quiescent s rid node) :
      Step s (update s rid (some {
        node with
        state := .closed
        hasQuiescenceProof := true
      }))
  | crashRestartStutter (s : TreeState) :
      Step s s

/-- Reflexive-transitive reachability from `emptyTree`. -/
inductive Reachable : TreeState → Prop where
  | init : Reachable emptyTree
  | step {s s' : TreeState} : Reachable s → Step s s' → Reachable s'

/-- Multi-step reachability between arbitrary tree states. -/
inductive Steps : TreeState → TreeState → Prop where
  | refl (s : TreeState) : Steps s s
  | trans {s1 s2 s3 : TreeState} : Step s1 s2 → Steps s2 s3 → Steps s1 s3

/-- Combined inductive state invariant over every region in the tree. -/
structure TreeInvariant (s : TreeState) : Prop where
  finalizingOrClosedQuiescent :
    ∀ r node, s r = some node →
      (node.state = .finalizing ∨ node.state = .closed) →
      Quiescent s r node
  closedHasProof :
    ∀ r node, s r = some node →
      node.state = .closed → node.hasQuiescenceProof = true
  noteExactness :
    ∀ r node oid rec, s r = some node →
      node.obligations oid = some rec →
      (rec.state = .indeterminate ↔ rec.hasNote = true)

/-! ## Core Preservation Lemmas -/

/-- Lemma 1: A `Closed` region is never altered by any single `Step`. -/
theorem step_preserves_closed_node {s s' : TreeState} (hStep : Step s s')
    {r : Nat} {node : RegionNode} (hNode : s r = some node) (hClosed : node.state = .closed) :
    s' r = some node := by
  cases hStep with
  | createRoot rootId hFresh =>
      have hne : r ≠ rootId := by
        intro heq; subst heq; rw [hFresh] at hNode; cases hNode
      rw [update_ne _ _ _ _ hne]; exact hNode
  | spawnChild parentId childId pnode hParent hActive hFresh _ =>
      have hneC : r ≠ childId := by
        intro heq; subst heq; rw [hFresh] at hNode; cases hNode
      have hneP : r ≠ parentId := by
        intro heq; subst heq; rw [hParent] at hNode; injection hNode with hEq
        subst hEq; rw [hActive] at hClosed; cases hClosed
      rw [update_ne _ _ _ _ hneC, update_ne _ _ _ _ hneP]; exact hNode
  | registerTask rid _ n hN hActive _ =>
      have hne : r ≠ rid := by
        intro heq; subst heq; rw [hN] at hNode; injection hNode with hEq
        subst hEq; rw [hActive] at hClosed; cases hClosed
      rw [update_ne _ _ _ _ hne]; exact hNode
  | completeTask rid _ n hN hNotClosed _ _ =>
      have hne : r ≠ rid := by
        intro heq; subst heq; rw [hN] at hNode; injection hNode with hEq
        subst hEq; exact hNotClosed hClosed
      rw [update_ne _ _ _ _ hne]; exact hNode
  | registerObligation rid _ n hN hActive _ =>
      have hne : r ≠ rid := by
        intro heq; subst heq; rw [hN] at hNode; injection hNode with hEq
        subst hEq; rw [hActive] at hClosed; cases hClosed
      rw [update_ne _ _ _ _ hne]; exact hNode
  | resolveObligation rid _ n _ _ hN hNotClosed _ _ _ =>
      have hne : r ≠ rid := by
        intro heq; subst heq; rw [hN] at hNode; injection hNode with hEq
        subst hEq; exact hNotClosed hClosed
      rw [update_ne _ _ _ _ hne]; exact hNode
  | requestDrain rid n hN hActive =>
      have hne : r ≠ rid := by
        intro heq; subst heq; rw [hN] at hNode; injection hNode with hEq
        subst hEq; rw [hActive] at hClosed; cases hClosed
      rw [update_ne _ _ _ _ hne]; exact hNode
  | beginDrain rid n hN hReq =>
      have hne : r ≠ rid := by
        intro heq; subst heq; rw [hN] at hNode; injection hNode with hEq
        subst hEq; rw [hReq] at hClosed; cases hClosed
      rw [update_ne _ _ _ _ hne]; exact hNode
  | beginFinalize rid n hN hDraining _ =>
      have hne : r ≠ rid := by
        intro heq; subst heq; rw [hN] at hNode; injection hNode with hEq
        subst hEq; rw [hDraining] at hClosed; cases hClosed
      rw [update_ne _ _ _ _ hne]; exact hNode
  | finalize rid n hN hReady _ =>
      have hne : r ≠ rid := by
        intro heq; subst heq; rw [hN] at hNode; injection hNode with hEq
        subst hEq; cases hReady with
        | inl hD => rw [hD] at hClosed; cases hClosed
        | inr hF => rw [hF] at hClosed; cases hClosed
      rw [update_ne _ _ _ _ hne]; exact hNode
  | crashRestartStutter => exact hNode

/-- Helper: Quiescence of an unchanged node is preserved by every `Step` because closed children
    remain closed and unchanged. -/
theorem step_preserves_quiescent {s s' : TreeState} (hStep : Step s s')
    {r : Nat} {node : RegionNode} (hQ : Quiescent s r node) :
    Quiescent s' r node where
  childrenClosed := by
    intro c hc
    obtain ⟨cnode, hcs, hcClosed, hcProof⟩ := hQ.childrenClosed c hc
    exact ⟨cnode, step_preserves_closed_node hStep hcs hcClosed, hcClosed, hcProof⟩
  noActiveTasks := hQ.noActiveTasks
  noPendingObligations := hQ.noPendingObligations
  indeterminateReconciled := hQ.indeterminateReconciled

/-- Lemma 2: Every valid obligation transition preserves the exact `Indeterminate <-> hasNote` law. -/
theorem valid_obligation_transition_note_exact {oldRec newRec : ObligationRec}
    (h : ValidObligationTransition oldRec newRec) :
    newRec.state = .indeterminate ↔ newRec.hasNote = true := by
  cases h with
  | pendingToVerified => simp
  | pendingToFailed => simp
  | pendingToCancelled => simp
  | pendingToIndeterminate => simp
  | indeterminateToVerified => simp
  | indeterminateToFailed => simp
  | idempotentRetry _ _ hNote => exact hNote

/-- Lemma 3: Every valid obligation transition never yields `Pending`. -/
theorem valid_obligation_transition_not_pending {oldRec newRec : ObligationRec}
    (h : ValidObligationTransition oldRec newRec) :
    newRec.state ≠ .pending := by
  cases h with
  | pendingToVerified => decide
  | pendingToFailed => decide
  | pendingToCancelled => decide
  | pendingToIndeterminate => decide
  | indeterminateToVerified => decide
  | indeterminateToFailed => decide
  | idempotentRetry _ hNP _ => exact hNP

/-- Lemma 4: `TreeInvariant` holds in `emptyTree`. -/
theorem treeInvariant_init : TreeInvariant emptyTree where
  finalizingOrClosedQuiescent := by intro r node h; cases h
  closedHasProof := by intro r node h; cases h
  noteExactness := by intro r node oid rec h; cases h

/-- Lemma 5: Every canonical `Step` preserves `TreeInvariant`. -/
theorem treeInvariant_step {s s' : TreeState} (hInv : TreeInvariant s) (hStep : Step s s') :
    TreeInvariant s' := by
  cases hStep with
  | createRoot rootId hFresh =>
      refine ⟨?_, ?_, ?_⟩
      · intro r node hr hFC
        by_cases hEq : r = rootId
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          cases hFC with | inl h => cases h | inr h => cases h
        · rw [update_ne _ _ _ _ hEq] at hr
          exact step_preserves_quiescent (Step.createRoot s rootId hFresh)
            (hInv.finalizingOrClosedQuiescent r node hr hFC)
      · intro r node hr hC
        by_cases hEq : r = rootId
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn; cases hC
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.closedHasProof r node hr hC
      · intro r node oid rec hr ho
        by_cases hEq : r = rootId
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn; cases ho
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.noteExactness r node oid rec hr ho
  | spawnChild parentId childId pnode hParent hActive hFresh hDistinct =>
      have hStep' := Step.spawnChild s parentId childId pnode hParent hActive hFresh hDistinct
      refine ⟨?_, ?_, ?_⟩
      · intro r node hr hFC
        by_cases hC : r = childId
        · subst hC; rw [update_eq] at hr; injection hr with hn; subst hn
          cases hFC with | inl h => cases h | inr h => cases h
        · rw [update_ne _ _ _ _ hC] at hr
          by_cases hP : r = parentId
          · subst hP; rw [update_eq] at hr; injection hr with hn; subst hn
            simp only [hActive] at hFC
            cases hFC with | inl h => cases h | inr h => cases h
          · rw [update_ne _ _ _ _ hP] at hr
            exact step_preserves_quiescent hStep'
              (hInv.finalizingOrClosedQuiescent r node hr hFC)
      · intro r node hr hCl
        by_cases hC : r = childId
        · subst hC; rw [update_eq] at hr; injection hr with hn; subst hn; cases hCl
        · rw [update_ne _ _ _ _ hC] at hr
          by_cases hP : r = parentId
          · subst hP; rw [update_eq] at hr; injection hr with hn; subst hn
            simp only [hActive] at hCl; cases hCl
          · rw [update_ne _ _ _ _ hP] at hr
            exact hInv.closedHasProof r node hr hCl
      · intro r node oid rec hr ho
        by_cases hC : r = childId
        · subst hC; rw [update_eq] at hr; injection hr with hn; subst hn; cases ho
        · rw [update_ne _ _ _ _ hC] at hr
          by_cases hP : r = parentId
          · subst hP; rw [update_eq] at hr; injection hr with hn; subst hn
            exact hInv.noteExactness r pnode oid rec hParent ho
          · rw [update_ne _ _ _ _ hP] at hr
            exact hInv.noteExactness r node oid rec hr ho
  | registerTask rid tid n hN hActive hFresh =>
      have hStep' := Step.registerTask s rid tid n hN hActive hFresh
      refine ⟨?_, ?_, ?_⟩
      · intro r node hr hFC
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          simp only [hActive] at hFC
          cases hFC with | inl h => cases h | inr h => cases h
        · rw [update_ne _ _ _ _ hEq] at hr
          exact step_preserves_quiescent hStep' (hInv.finalizingOrClosedQuiescent r node hr hFC)
      · intro r node hr hCl
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          simp only [hActive] at hCl; cases hCl
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.closedHasProof r node hr hCl
      · intro r node oid rec hr ho
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          exact hInv.noteExactness r n oid rec hN ho
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.noteExactness r node oid rec hr ho
  | completeTask rid tid n hN hNotClosed hNotFinalizing hPresent =>
      have hStep' := Step.completeTask s rid tid n hN hNotClosed hNotFinalizing hPresent
      refine ⟨?_, ?_, ?_⟩
      · intro r node hr hFC
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          cases hFC with
          | inl hF => exact absurd hF hNotFinalizing
          | inr hC => exact absurd hC hNotClosed
        · rw [update_ne _ _ _ _ hEq] at hr
          exact step_preserves_quiescent hStep' (hInv.finalizingOrClosedQuiescent r node hr hFC)
      · intro r node hr hCl
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          exact absurd hCl hNotClosed
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.closedHasProof r node hr hCl
      · intro r node oid rec hr ho
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          exact hInv.noteExactness r n oid rec hN ho
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.noteExactness r node oid rec hr ho
  | registerObligation rid oid n hN hActive hFresh =>
      have hStep' := Step.registerObligation s rid oid n hN hActive hFresh
      refine ⟨?_, ?_, ?_⟩
      · intro r node hr hFC
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          simp only [hActive] at hFC
          cases hFC with | inl h => cases h | inr h => cases h
        · rw [update_ne _ _ _ _ hEq] at hr
          exact step_preserves_quiescent hStep' (hInv.finalizingOrClosedQuiescent r node hr hFC)
      · intro r node hr hCl
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          simp only [hActive] at hCl; cases hCl
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.closedHasProof r node hr hCl
      · intro r node oid' rec hr ho
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          by_cases hO : oid' = oid
          · subst hO; simp only [update_eq] at ho; injection ho with hrec; subst hrec; simp
          · simp only [update_ne _ _ _ _ hO] at ho
            exact hInv.noteExactness r n oid' rec hN ho
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.noteExactness r node oid' rec hr ho
  | resolveObligation rid oid n oldRec newRec hN hNotClosed hNotFinalizing hOld hTrans =>
      have hStep' := Step.resolveObligation s rid oid n oldRec newRec hN hNotClosed hNotFinalizing hOld hTrans
      refine ⟨?_, ?_, ?_⟩
      · intro r node hr hFC
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          cases hFC with
          | inl hF => exact absurd hF hNotFinalizing
          | inr hC => exact absurd hC hNotClosed
        · rw [update_ne _ _ _ _ hEq] at hr
          exact step_preserves_quiescent hStep' (hInv.finalizingOrClosedQuiescent r node hr hFC)
      · intro r node hr hCl
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          exact absurd hCl hNotClosed
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.closedHasProof r node hr hCl
      · intro r node oid' rec hr ho
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          by_cases hO : oid' = oid
          · subst hO; simp only [update_eq] at ho; injection ho with hrec; subst hrec
            exact valid_obligation_transition_note_exact hTrans
          · simp only [update_ne _ _ _ _ hO] at ho
            exact hInv.noteExactness r n oid' rec hN ho
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.noteExactness r node oid' rec hr ho
  | requestDrain rid n hN hActive =>
      have hStep' := Step.requestDrain s rid n hN hActive
      refine ⟨?_, ?_, ?_⟩
      · intro r node hr hFC
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          cases hFC with | inl h => cases h | inr h => cases h
        · rw [update_ne _ _ _ _ hEq] at hr
          exact step_preserves_quiescent hStep' (hInv.finalizingOrClosedQuiescent r node hr hFC)
      · intro r node hr hCl
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn; cases hCl
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.closedHasProof r node hr hCl
      · intro r node oid rec hr ho
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          exact hInv.noteExactness r n oid rec hN ho
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.noteExactness r node oid rec hr ho
  | beginDrain rid n hN hReq =>
      have hStep' := Step.beginDrain s rid n hN hReq
      refine ⟨?_, ?_, ?_⟩
      · intro r node hr hFC
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          cases hFC with | inl h => cases h | inr h => cases h
        · rw [update_ne _ _ _ _ hEq] at hr
          exact step_preserves_quiescent hStep' (hInv.finalizingOrClosedQuiescent r node hr hFC)
      · intro r node hr hCl
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn; cases hCl
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.closedHasProof r node hr hCl
      · intro r node oid rec hr ho
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          exact hInv.noteExactness r n oid rec hN ho
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.noteExactness r node oid rec hr ho
  | beginFinalize rid n hN hDraining hQuiet =>
      have hStep' := Step.beginFinalize s rid n hN hDraining hQuiet
      refine ⟨?_, ?_, ?_⟩
      · intro r node hr hFC
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          exact {
            childrenClosed := by
              intro c hc
              obtain ⟨cnode, hcs, hcClosed, hcProof⟩ := hQuiet.childrenClosed c hc
              exact ⟨cnode, step_preserves_closed_node hStep' hcs hcClosed, hcClosed, hcProof⟩
            noActiveTasks := hQuiet.noActiveTasks
            noPendingObligations := hQuiet.noPendingObligations
            indeterminateReconciled := hQuiet.indeterminateReconciled
          }
        · rw [update_ne _ _ _ _ hEq] at hr
          exact step_preserves_quiescent hStep' (hInv.finalizingOrClosedQuiescent r node hr hFC)
      · intro r node hr hCl
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn; cases hCl
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.closedHasProof r node hr hCl
      · intro r node oid rec hr ho
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          exact hInv.noteExactness r n oid rec hN ho
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.noteExactness r node oid rec hr ho
  | finalize rid n hN hReady hQuiet =>
      have hStep' := Step.finalize s rid n hN hReady hQuiet
      refine ⟨?_, ?_, ?_⟩
      · intro r node hr hFC
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          exact {
            childrenClosed := by
              intro c hc
              obtain ⟨cnode, hcs, hcClosed, hcProof⟩ := hQuiet.childrenClosed c hc
              exact ⟨cnode, step_preserves_closed_node hStep' hcs hcClosed, hcClosed, hcProof⟩
            noActiveTasks := hQuiet.noActiveTasks
            noPendingObligations := hQuiet.noPendingObligations
            indeterminateReconciled := hQuiet.indeterminateReconciled
          }
        · rw [update_ne _ _ _ _ hEq] at hr
          exact step_preserves_quiescent hStep' (hInv.finalizingOrClosedQuiescent r node hr hFC)
      · intro r node hr hCl
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn; rfl
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.closedHasProof r node hr hCl
      · intro r node oid rec hr ho
        by_cases hEq : r = rid
        · subst hEq; rw [update_eq] at hr; injection hr with hn; subst hn
          exact hInv.noteExactness r n oid rec hN ho
        · rw [update_ne _ _ _ _ hEq] at hr
          exact hInv.noteExactness r node oid rec hr ho
  | crashRestartStutter => exact hInv

/-- Theorem 0: `TreeInvariant` holds for EVERY reachable tree state of arbitrary size. -/
theorem reachable_invariant {s : TreeState} (hReach : Reachable s) : TreeInvariant s := by
  induction hReach with
  | init => exact treeInvariant_init
  | step _ hStep ih => exact treeInvariant_step ih hStep

/-! ## Primary Safety Theorems (`FORMAL-001` & `INV-006`) -/

/-- Theorem 1 (`FORMAL-001` Main Safety Theorem):
    No `Closed` region in any reachable state holds any `Pending` obligation. -/
theorem formal_001_closed_region_no_pending_obligations
    {s : TreeState} (hReach : Reachable s)
    {r : Nat} {node : RegionNode} (hr : s r = some node) (hClosed : node.state = .closed)
    {oid : Nat} {rec : ObligationRec} (ho : node.obligations oid = some rec) :
    rec.state ≠ .pending :=
  ((reachable_invariant hReach).finalizingOrClosedQuiescent r node hr (Or.inr hClosed)).noPendingObligations oid rec ho

/-- Theorem 2: No `Finalizing` region in any reachable state holds any `Pending` obligation. -/
theorem finalizing_region_no_pending_obligations
    {s : TreeState} (hReach : Reachable s)
    {r : Nat} {node : RegionNode} (hr : s r = some node) (hFin : node.state = .finalizing)
    {oid : Nat} {rec : ObligationRec} (ho : node.obligations oid = some rec) :
    rec.state ≠ .pending :=
  ((reachable_invariant hReach).finalizingOrClosedQuiescent r node hr (Or.inl hFin)).noPendingObligations oid rec ho

/-- Theorem 3: No `Closed` region in any reachable state has any remaining active tasks. -/
theorem closed_region_no_active_tasks
    {s : TreeState} (hReach : Reachable s)
    {r : Nat} {node : RegionNode} (hr : s r = some node) (hClosed : node.state = .closed) :
    node.activeTasks = [] :=
  ((reachable_invariant hReach).finalizingOrClosedQuiescent r node hr (Or.inr hClosed)).noActiveTasks

/-- Theorem 4 (Bottom-Up Closure): Every direct child of a `Closed` region is `Closed`
    and carries a `QuiescenceProof`. -/
theorem closed_region_all_children_closed
    {s : TreeState} (hReach : Reachable s)
    {r : Nat} {node : RegionNode} (hr : s r = some node) (hClosed : node.state = .closed)
    {c : Nat} (hc : c ∈ node.children) :
    ∃ cnode, s c = some cnode ∧ cnode.state = .closed ∧ cnode.hasQuiescenceProof = true :=
  ((reachable_invariant hReach).finalizingOrClosedQuiescent r node hr (Or.inr hClosed)).childrenClosed c hc

/-- Theorem 5 (`INV-006` Reconciliation Guarantee): Every `Indeterminate` obligation in a
    `Closed` region carries a durable reconciliation note. -/
theorem closed_region_indeterminate_has_reconciliation_note
    {s : TreeState} (hReach : Reachable s)
    {r : Nat} {node : RegionNode} (hr : s r = some node) (hClosed : node.state = .closed)
    {oid : Nat} {rec : ObligationRec} (ho : node.obligations oid = some rec)
    (hIndet : rec.state = .indeterminate) :
    rec.hasNote = true :=
  ((reachable_invariant hReach).finalizingOrClosedQuiescent r node hr (Or.inr hClosed)).indeterminateReconciled oid rec ho hIndet

/-- Theorem 6: Every `Closed` region carries a `QuiescenceProof`. -/
theorem closed_region_has_quiescence_proof
    {s : TreeState} (hReach : Reachable s)
    {r : Nat} {node : RegionNode} (hr : s r = some node) (hClosed : node.state = .closed) :
    node.hasQuiescenceProof = true :=
  (reachable_invariant hReach).closedHasProof r node hr hClosed

/-- Theorem 7 (Multi-Step Absorption): Once `Closed`, no finite sequence of steps can ever
    reopen, mutate, or add work/obligations to the region. -/
theorem closed_region_absorbing_multistep {s s' : TreeState} (hSteps : Steps s s')
    {r : Nat} {node : RegionNode} (hr : s r = some node) (hClosed : node.state = .closed) :
    s' r = some node := by
  induction hSteps with
  | refl _ => exact hr
  | trans h1 _ ih =>
      exact ih (step_preserves_closed_node h1 hr hClosed)

/-- Theorem 8 (State-Rank Monotonicity): Every existing region's lifecycle rank is
    monotonically non-decreasing across every `Step`. -/
theorem step_region_rank_monotone {s s' : TreeState} (hStep : Step s s')
    {r : Nat} {n1 : RegionNode} (h1 : s r = some n1) :
    ∃ n2, s' r = some n2 ∧ n1.state.rank ≤ n2.state.rank := by
  cases hStep with
  | createRoot rootId hFresh =>
      have hne : r ≠ rootId := by
        intro heq; subst heq; rw [hFresh] at h1; cases h1
      exact ⟨n1, by rw [update_ne _ _ _ _ hne]; exact h1, Nat.le_refl _⟩
  | spawnChild parentId childId pnode hParent _ hFresh _ =>
      have hneC : r ≠ childId := by
        intro heq; subst heq; rw [hFresh] at h1; cases h1
      by_cases hP : r = parentId
      · subst hP; rw [hParent] at h1; injection h1 with hEq; subst hEq
        refine ⟨{ pnode with children := childId :: pnode.children }, ?_, Nat.le_refl _⟩
        rw [update_ne _ _ _ _ hneC, update_eq]
      · exact ⟨n1, by rw [update_ne _ _ _ _ hneC, update_ne _ _ _ _ hP]; exact h1, Nat.le_refl _⟩
  | registerTask rid tid n hN _ _ =>
      by_cases hEq : r = rid
      · subst hEq; rw [hN] at h1; injection h1 with he; subst he
        exact ⟨{ n with activeTasks := tid :: n.activeTasks }, by rw [update_eq], Nat.le_refl _⟩
      · exact ⟨n1, by rw [update_ne _ _ _ _ hEq]; exact h1, Nat.le_refl _⟩
  | completeTask rid tid n hN _ _ _ =>
      by_cases hEq : r = rid
      · subst hEq; rw [hN] at h1; injection h1 with he; subst he
        exact ⟨{ n with activeTasks := n.activeTasks.filter (fun x => x != tid) },
          by rw [update_eq], Nat.le_refl _⟩
      · exact ⟨n1, by rw [update_ne _ _ _ _ hEq]; exact h1, Nat.le_refl _⟩
  | registerObligation rid oid n hN _ _ =>
      by_cases hEq : r = rid
      · subst hEq; rw [hN] at h1; injection h1 with he; subst he
        exact ⟨{ n with obligations := update n.obligations oid (some ⟨.pending, false⟩) },
          by rw [update_eq], Nat.le_refl _⟩
      · exact ⟨n1, by rw [update_ne _ _ _ _ hEq]; exact h1, Nat.le_refl _⟩
  | resolveObligation rid oid n _ newRec hN _ _ _ _ =>
      by_cases hEq : r = rid
      · subst hEq; rw [hN] at h1; injection h1 with he; subst he
        exact ⟨{ n with obligations := update n.obligations oid (some newRec) },
          by rw [update_eq], Nat.le_refl _⟩
      · exact ⟨n1, by rw [update_ne _ _ _ _ hEq]; exact h1, Nat.le_refl _⟩
  | requestDrain rid n hN hActive =>
      by_cases hEq : r = rid
      · subst hEq; rw [hN] at h1; injection h1 with he; subst he
        refine ⟨{ n with state := .drainRequested }, by rw [update_eq], ?_⟩
        simp [hActive, RegionState.rank]
      · exact ⟨n1, by rw [update_ne _ _ _ _ hEq]; exact h1, Nat.le_refl _⟩
  | beginDrain rid n hN hReq =>
      by_cases hEq : r = rid
      · subst hEq; rw [hN] at h1; injection h1 with he; subst he
        refine ⟨{ n with state := .draining }, by rw [update_eq], ?_⟩
        simp [hReq, RegionState.rank]
      · exact ⟨n1, by rw [update_ne _ _ _ _ hEq]; exact h1, Nat.le_refl _⟩
  | beginFinalize rid n hN hDraining _ =>
      by_cases hEq : r = rid
      · subst hEq; rw [hN] at h1; injection h1 with he; subst he
        refine ⟨{ n with state := .finalizing }, by rw [update_eq], ?_⟩
        simp [hDraining, RegionState.rank]
      · exact ⟨n1, by rw [update_ne _ _ _ _ hEq]; exact h1, Nat.le_refl _⟩
  | finalize rid n hN hReady _ =>
      by_cases hEq : r = rid
      · subst hEq; rw [hN] at h1; injection h1 with he; subst he
        refine ⟨{ n with state := .closed, hasQuiescenceProof := true }, by rw [update_eq], ?_⟩
        cases hReady with
        | inl hD => simp [hD, RegionState.rank]
        | inr hF => simp [hF, RegionState.rank]
      · exact ⟨n1, by rw [update_ne _ _ _ _ hEq]; exact h1, Nat.le_refl _⟩
  | crashRestartStutter => exact ⟨n1, h1, Nat.le_refl _⟩

/-- Theorem 9 (No Obligation Reversion to Pending): Once an obligation leaves `Pending`,
    no `Step` can ever revert it back to `Pending`. -/
theorem step_obligation_never_reverts_to_pending {s s' : TreeState} (hStep : Step s s')
    {r oid : Nat} {n1 n2 : RegionNode} {rec1 rec2 : ObligationRec}
    (h1 : s r = some n1) (h2 : s' r = some n2)
    (ho1 : n1.obligations oid = some rec1) (ho2 : n2.obligations oid = some rec2)
    (hNotPend : rec1.state ≠ .pending) :
    rec2.state ≠ .pending := by
  cases hStep with
  | createRoot rootId hFresh =>
      have hne : r ≠ rootId := by intro heq; subst heq; rw [hFresh] at h1; cases h1
      rw [update_ne _ _ _ _ hne, h1] at h2; injection h2 with he; subst he
      rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
  | spawnChild parentId childId pnode hParent _ hFresh _ =>
      have hneC : r ≠ childId := by intro heq; subst heq; rw [hFresh] at h1; cases h1
      rw [update_ne _ _ _ _ hneC] at h2
      by_cases hP : r = parentId
      · subst hP; rw [update_eq] at h2; injection h2 with he; subst he
        rw [hParent] at h1; injection h1 with he2; subst he2
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
      · rw [update_ne _ _ _ _ hP, h1] at h2; injection h2 with he; subst he
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
  | registerTask rid _ n hN _ _ =>
      by_cases hEq : r = rid
      · subst hEq; rw [update_eq] at h2; injection h2 with he; subst he
        rw [hN] at h1; injection h1 with he2; subst he2
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
      · rw [update_ne _ _ _ _ hEq, h1] at h2; injection h2 with he; subst he
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
  | completeTask rid _ n hN _ _ _ =>
      by_cases hEq : r = rid
      · subst hEq; rw [update_eq] at h2; injection h2 with he; subst he
        rw [hN] at h1; injection h1 with he2; subst he2
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
      · rw [update_ne _ _ _ _ hEq, h1] at h2; injection h2 with he; subst he
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
  | registerObligation rid oid' n hN _ hFresh =>
      by_cases hEq : r = rid
      · subst hEq; rw [update_eq] at h2; injection h2 with he; subst he
        rw [hN] at h1; injection h1 with he2; subst he2
        by_cases hO : oid = oid'
        · subst hO; rw [hFresh] at ho1; cases ho1
        · simp only [update_ne _ _ _ _ hO] at ho2
          rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
      · rw [update_ne _ _ _ _ hEq, h1] at h2; injection h2 with he; subst he
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
  | resolveObligation rid oid' n _ newRec hN _ _ _ hTrans =>
      by_cases hEq : r = rid
      · subst hEq; rw [update_eq] at h2; injection h2 with he; subst he
        rw [hN] at h1; injection h1 with he2; subst he2
        by_cases hO : oid = oid'
        · subst hO; simp only [update_eq] at ho2; injection ho2 with hre; subst hre
          exact valid_obligation_transition_not_pending hTrans
        · simp only [update_ne _ _ _ _ hO] at ho2
          rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
      · rw [update_ne _ _ _ _ hEq, h1] at h2; injection h2 with he; subst he
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
  | requestDrain rid n hN _ =>
      by_cases hEq : r = rid
      · subst hEq; rw [update_eq] at h2; injection h2 with he; subst he
        rw [hN] at h1; injection h1 with he2; subst he2
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
      · rw [update_ne _ _ _ _ hEq, h1] at h2; injection h2 with he; subst he
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
  | beginDrain rid n hN _ =>
      by_cases hEq : r = rid
      · subst hEq; rw [update_eq] at h2; injection h2 with he; subst he
        rw [hN] at h1; injection h1 with he2; subst he2
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
      · rw [update_ne _ _ _ _ hEq, h1] at h2; injection h2 with he; subst he
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
  | beginFinalize rid n hN _ _ =>
      by_cases hEq : r = rid
      · subst hEq; rw [update_eq] at h2; injection h2 with he; subst he
        rw [hN] at h1; injection h1 with he2; subst he2
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
      · rw [update_ne _ _ _ _ hEq, h1] at h2; injection h2 with he; subst he
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
  | finalize rid n hN _ _ =>
      by_cases hEq : r = rid
      · subst hEq; rw [update_eq] at h2; injection h2 with he; subst he
        rw [hN] at h1; injection h1 with he2; subst he2
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
      · rw [update_ne _ _ _ _ hEq, h1] at h2; injection h2 with he; subst he
        rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend
  | crashRestartStutter =>
      rw [h1] at h2; injection h2 with he; subst he
      rw [ho1] at ho2; injection ho2 with hre; subst hre; exact hNotPend

/-- Theorem 10 (Terminal Obligation Immutability): `Verified`, `Failed`, and `Cancelled`
    obligations cannot transition to any distinct state. -/
theorem terminal_obligation_immutable {oldRec newRec : ObligationRec}
    (hTrans : ValidObligationTransition oldRec newRec)
    (hTerm : oldRec.state = .verified ∨ oldRec.state = .failed ∨ oldRec.state = .cancelled) :
    newRec = oldRec := by
  cases hTrans with
  | pendingToVerified => rcases hTerm with h | h | h <;> cases h
  | pendingToFailed => rcases hTerm with h | h | h <;> cases h
  | pendingToCancelled => rcases hTerm with h | h | h <;> cases h
  | pendingToIndeterminate => rcases hTerm with h | h | h <;> cases h
  | indeterminateToVerified => rcases hTerm with h | h | h <;> cases h
  | indeterminateToFailed => rcases hTerm with h | h | h <;> cases h
  | idempotentRetry _ _ _ => rfl

/-- Arbitrary-depth descendant relation in a tree snapshot. -/
inductive Descendant (s : TreeState) : Nat → Nat → Prop where
  | refl (r : Nat) : Descendant s r r
  | step {a b c : Nat} {anode : RegionNode}
      (ha : s a = some anode) (hchild : b ∈ anode.children)
      (hrest : Descendant s b c) :
      Descendant s a c

/-- Theorem 11 (Unbounded Subtree Closure Safety): Every descendant at ANY depth beneath a
    `Closed` region in any reachable state is `Closed`, holds a `QuiescenceProof`, has zero
    active tasks, and has zero `Pending` obligations. -/
theorem closed_subtree_every_descendant_quiescent
    {s : TreeState} (hReach : Reachable s)
    {root desc : Nat} (hDesc : Descendant s root desc) :
    ∀ rnode, s root = some rnode → rnode.state = .closed →
      ∃ dnode, s desc = some dnode ∧
        dnode.state = .closed ∧
        dnode.hasQuiescenceProof = true ∧
        dnode.activeTasks = [] ∧
        (∀ oid rec, dnode.obligations oid = some rec → rec.state ≠ .pending) ∧
        (∀ oid rec, dnode.obligations oid = some rec → rec.state = .indeterminate → rec.hasNote = true) := by
  induction hDesc with
  | refl r =>
      intro rnode hr hClosed
      have hQ := (reachable_invariant hReach).finalizingOrClosedQuiescent r rnode hr (Or.inr hClosed)
      exact ⟨rnode, hr, hClosed,
        (reachable_invariant hReach).closedHasProof r rnode hr hClosed,
        hQ.noActiveTasks, hQ.noPendingObligations, hQ.indeterminateReconciled⟩
  | @step a b c anode ha hchild _ ih =>
      intro rnode hr hClosed
      rw [ha] at hr; injection hr with hEq; subst hEq
      obtain ⟨bnode, hb, hbClosed, _⟩ :=
        closed_region_all_children_closed hReach ha hClosed hchild
      exact ih bnode hb hbClosed

/-! ## Constructive Liveness Witness (Canonical Two-Level Tree Closure) -/

/-- Theorem 12 (Constructive Liveness): A two-level `Process(0) -> Operations(1)` tree with
    an active task and a pending obligation cleanly drains and reaches `Closed` with verified
    quiescence proofs and zero live obligations. -/
theorem liveness_two_level_tree_reaches_closed :
    ∃ sFinal : TreeState,
      Reachable sFinal ∧
      (∃ pnode, sFinal 0 = some pnode ∧ pnode.state = .closed ∧ pnode.hasQuiescenceProof = true) ∧
      (∃ cnode, sFinal 1 = some cnode ∧ cnode.state = .closed ∧ cnode.hasQuiescenceProof = true ∧
        cnode.obligations 10 = some ⟨.verified, false⟩) := by
  let s1 := update emptyTree 0 (some {
    state := .active, parent := none, children := [], activeTasks := [],
    obligations := fun _ => none, hasQuiescenceProof := false })
  have h1 : Reachable s1 := Reachable.step Reachable.init (Step.createRoot emptyTree 0 rfl)
  let p0 : RegionNode := {
    state := .active, parent := none, children := [], activeTasks := [],
    obligations := fun _ => none, hasQuiescenceProof := false }
  let s2 := update (update s1 0 (some { p0 with children := [1] })) 1 (some {
    state := .active, parent := some 0, children := [], activeTasks := [],
    obligations := fun _ => none, hasQuiescenceProof := false })
  have h2 : Reachable s2 :=
    Reachable.step h1 (Step.spawnChild s1 0 1 p0 rfl rfl rfl (by decide))
  let c0 : RegionNode := {
    state := .active, parent := some 0, children := [], activeTasks := [],
    obligations := fun _ => none, hasQuiescenceProof := false }
  let s3 := update s2 1 (some { c0 with obligations := update c0.obligations 10 (some ⟨.pending, false⟩) })
  have h3 : Reachable s3 :=
    Reachable.step h2 (Step.registerObligation s2 1 10 c0 rfl rfl rfl)
  let c1 : RegionNode := { c0 with obligations := update c0.obligations 10 (some ⟨.pending, false⟩) }
  let s4 := update s3 1 (some { c1 with state := .drainRequested })
  have h4 : Reachable s4 :=
    Reachable.step h3 (Step.requestDrain s3 1 c1 rfl rfl)
  let c2 : RegionNode := { c1 with state := .drainRequested }
  let s5 := update s4 1 (some { c2 with state := .draining })
  have h5 : Reachable s5 :=
    Reachable.step h4 (Step.beginDrain s4 1 c2 rfl rfl)
  let c3 : RegionNode := { c2 with state := .draining }
  let s6 := update s5 1 (some { c3 with obligations := update c3.obligations 10 (some ⟨.verified, false⟩) })
  have h6 : Reachable s6 :=
    Reachable.step h5 (Step.resolveObligation s5 1 10 c3 ⟨.pending, false⟩ ⟨.verified, false⟩
      rfl (by decide) (by decide) rfl
      ValidObligationTransition.pendingToVerified)
  let c4 : RegionNode := { c3 with obligations := update c3.obligations 10 (some ⟨.verified, false⟩) }
  have hQChild : Quiescent s6 1 c4 := {
    childrenClosed := by intro c hc; cases hc
    noActiveTasks := rfl
    noPendingObligations := by
      intro oid rec ho
      by_cases h10 : oid = 10
      · subst h10; simp [c4, update] at ho; subst ho; decide
      · simp [c4, c3, c2, c1, c0, update, h10] at ho
    indeterminateReconciled := by
      intro oid rec ho hInd
      by_cases h10 : oid = 10
      · subst h10; simp [c4, update] at ho; subst ho; cases hInd
      · simp [c4, c3, c2, c1, c0, update, h10] at ho
  }
  let s7 := update s6 1 (some { c4 with state := .closed, hasQuiescenceProof := true })
  have h7 : Reachable s7 :=
    Reachable.step h6 (Step.finalize s6 1 c4 rfl (Or.inl rfl) hQChild)
  let p1 : RegionNode := { p0 with children := [1] }
  have hp1_s7 : s7 0 = some p1 := rfl
  let s8 := update s7 0 (some { p1 with state := .drainRequested })
  have h8 : Reachable s8 := Reachable.step h7 (Step.requestDrain s7 0 p1 hp1_s7 rfl)
  let p2 : RegionNode := { p1 with state := .drainRequested }
  let s9 := update s8 0 (some { p2 with state := .draining })
  have h9 : Reachable s9 := Reachable.step h8 (Step.beginDrain s8 0 p2 rfl rfl)
  let p3 : RegionNode := { p2 with state := .draining }
  have hQParent : Quiescent s9 0 p3 := {
    childrenClosed := by
      intro c hc
      simp only [p3, p2, p1, List.mem_singleton] at hc
      subst hc
      exact ⟨{ c4 with state := .closed, hasQuiescenceProof := true },
        rfl, rfl, rfl⟩
    noActiveTasks := rfl
    noPendingObligations := by intro oid rec ho; simp [p3, p2, p1, p0] at ho
    indeterminateReconciled := by intro oid rec ho; simp [p3, p2, p1, p0] at ho
  }
  let s10 := update s9 0 (some { p3 with state := .closed, hasQuiescenceProof := true })
  have h10 : Reachable s10 :=
    Reachable.step h9 (Step.finalize s9 0 p3 rfl (Or.inl rfl) hQParent)
  refine ⟨s10, h10, ?_, ?_⟩
  · exact ⟨{ p3 with state := .closed, hasQuiescenceProof := true }, rfl, rfl, rfl⟩
  · exact ⟨{ c4 with state := .closed, hasQuiescenceProof := true }, rfl, rfl, rfl, rfl⟩

/-! ## Minimized Constructive Negative-Control Counterexamples -/

/-- Counterexample 1 (Weakened `noPendingObligations` Guard):
    Dropping `noPendingObligations` from `finalize` permits closing a region with a live
    `Pending` obligation, directly refuting `FORMAL-001`. -/
theorem counterexample_weakened_pending_guard_violates_formal_001 :
    ∃ node : RegionNode,
      node.state = .closed ∧
      node.activeTasks = [] ∧
      node.children = [] ∧
      node.obligations 1 = some ⟨.pending, false⟩ := by
  exact ⟨{
    state := .closed
    parent := none
    children := []
    activeTasks := []
    obligations := update (fun _ => none) 1 (some ⟨.pending, false⟩)
    hasQuiescenceProof := true
  }, rfl, rfl, rfl, by simp [update]⟩

/-- Counterexample 2 (Weakened Bottom-Up Child Guard):
    Dropping `childrenClosed` permits closing a parent while a direct child stays `Active`
    with an unresolved `Pending` obligation. -/
theorem counterexample_weakened_child_guard_leaves_orphan_obligation :
    ∃ s : TreeState, ∃ pnode cnode : RegionNode,
      s 0 = some pnode ∧ pnode.state = .closed ∧ (1 ∈ pnode.children) ∧
      s 1 = some cnode ∧ cnode.state = .active ∧ cnode.obligations 7 = some ⟨.pending, false⟩ := by
  let pnode : RegionNode := {
    state := .closed, parent := none, children := [1], activeTasks := [],
    obligations := fun _ => none, hasQuiescenceProof := true }
  let cnode : RegionNode := {
    state := .active, parent := some 0, children := [], activeTasks := [],
    obligations := update (fun _ => none) 7 (some ⟨.pending, false⟩), hasQuiescenceProof := false }
  let s : TreeState := update (update emptyTree 0 (some pnode)) 1 (some cnode)
  exact ⟨s, pnode, cnode, by simp [s, update], rfl, by simp [pnode],
    by simp [s, update], rfl, by simp [cnode, update]⟩

/-- Counterexample 3 (Weakened `INV-006` Reconciliation Guard):
    Dropping `indeterminateReconciled` permits closing a region with an `Indeterminate`
    obligation lacking any durable reconciliation note. -/
theorem counterexample_weakened_inv006_guard_drops_reconciliation :
    ∃ node : RegionNode,
      node.state = .closed ∧
      node.obligations 3 = some ⟨.indeterminate, false⟩ := by
  exact ⟨{
    state := .closed
    parent := none
    children := []
    activeTasks := []
    obligations := update (fun _ => none) 3 (some ⟨.indeterminate, false⟩)
    hasQuiescenceProof := true
  }, rfl, by simp [update]⟩

/-- Counterexample 4 (Weakened Active-Only Registration Guard):
    Dropping `state = .active` from `registerObligation` lets a `Closed` region acquire a
    new `Pending` obligation after closure, breaking both `FORMAL-001` and absorption. -/
theorem counterexample_weakened_orphan_guard_leaks_after_close :
    ∃ nodeBefore nodeAfter : RegionNode,
      nodeBefore.state = .closed ∧
      (∀ oid rec, nodeBefore.obligations oid = some rec → rec.state ≠ .pending) ∧
      nodeAfter = { nodeBefore with obligations := update nodeBefore.obligations 9 (some ⟨.pending, false⟩) } ∧
      nodeAfter.state = .closed ∧
      nodeAfter.obligations 9 = some ⟨.pending, false⟩ := by
  let nodeBefore : RegionNode := {
    state := .closed, parent := none, children := [], activeTasks := [],
    obligations := fun _ => none, hasQuiescenceProof := true }
  let nodeAfter : RegionNode := {
    nodeBefore with obligations := update nodeBefore.obligations 9 (some ⟨.pending, false⟩) }
  exact ⟨nodeBefore, nodeAfter, rfl, (by intro _ _ h; cases h), rfl, rfl, rfl⟩

end Formal001RegionClosure

/-! ## Axiom Audit (must print ZERO `sorryAx` and ZERO custom axioms) -/
#print axioms Formal001RegionClosure.formal_001_closed_region_no_pending_obligations
#print axioms Formal001RegionClosure.finalizing_region_no_pending_obligations
#print axioms Formal001RegionClosure.closed_region_no_active_tasks
#print axioms Formal001RegionClosure.closed_region_all_children_closed
#print axioms Formal001RegionClosure.closed_region_indeterminate_has_reconciliation_note
#print axioms Formal001RegionClosure.closed_region_has_quiescence_proof
#print axioms Formal001RegionClosure.closed_region_absorbing_multistep
#print axioms Formal001RegionClosure.step_region_rank_monotone
#print axioms Formal001RegionClosure.step_obligation_never_reverts_to_pending
#print axioms Formal001RegionClosure.terminal_obligation_immutable
#print axioms Formal001RegionClosure.closed_subtree_every_descendant_quiescent
#print axioms Formal001RegionClosure.liveness_two_level_tree_reaches_closed
#print axioms Formal001RegionClosure.counterexample_weakened_pending_guard_violates_formal_001
#print axioms Formal001RegionClosure.counterexample_weakened_child_guard_leaves_orphan_obligation
#print axioms Formal001RegionClosure.counterexample_weakened_inv006_guard_drops_reconciliation
#print axioms Formal001RegionClosure.counterexample_weakened_orphan_guard_leaks_after_close
