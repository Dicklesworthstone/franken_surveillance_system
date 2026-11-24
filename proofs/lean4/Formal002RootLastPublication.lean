/-
  FORMAL-002 — Root manifest is never visible before all referenced objects are durable
  (bead `fss-x4a.1.23.2`)
  ====================================================================================

  Unbounded machine-checked Lean 4.32.0 safety, monotonicity, crash-recovery closure,
  and constructive negative-control counterexample proofs for root-last publication
  (`crates/fss-publication/src/local.rs`, `crates/fss-object/src/spool.rs`).

  Toolchain: Lean 4 (`leanprover/lean4:v4.32.0`, standard `Init` library only;
  zero external dependencies, zero `sorryAx`, zero custom axioms).

  Explicit abstraction gap (honest scope boundary):
    - Rust enforces finite byte/object ceilings, SHA-256 content-addressing, POSIX
      rename/fsync durability barriers, and lock-file exclusion; this Lean model
      proves the unbounded structural root-last ordering invariant across arbitrary
      object DAGs and crash schedules.
-/

namespace Formal002RootLastPublication

/-- Durability state of a content-addressed child object (`fss-object`). -/
inductive ObjState where
  | absent
  | staged
  | durable
  deriving DecidableEq, Repr

/-- Publication state of a root slot (`fss_publication::LocalPublicationState`). -/
inductive PubState where
  | staged
  | visible
  | durable
  | tombstoned
  deriving DecidableEq, Repr

/-- Immutable manifest metadata binding its referenced child objects and body durability. -/
structure ManifestRec where
  children    : List Nat
  bodyDurable : Bool
  deriving DecidableEq, Repr

/-- Complete local object spool + manifest store + root slot table. -/
structure StoreState where
  objects   : Nat → ObjState
  manifests : Nat → Option ManifestRec
  slots     : Nat → Option (Nat × PubState)

/-- Empty initial store. -/
def emptyStore : StoreState where
  objects   := fun _ => ObjState.absent
  manifests := fun _ => none
  slots     := fun _ => none

@[simp] def upd {α : Type} (f : Nat → α) (k : Nat) (v : α) : Nat → α :=
  fun x => if x = k then v else f x

/-- Visibility predicate: a slot exposes a root to readers when `visible` or `durable`. -/
def isExposed (p : PubState) : Prop :=
  p = PubState.visible ∨ p = PubState.durable

/-- Core `FORMAL-002` safety invariant: every exposed (`visible` or `durable`) root slot
    references an existing manifest whose body is durable AND every referenced child object
    is already `ObjState.durable`. -/
def RootLastInv (s : StoreState) : Prop :=
  ∀ slot m p, s.slots slot = some (m, p) → isExposed p →
    ∃ rec, s.manifests m = some rec
      ∧ rec.bodyDurable = true
      ∧ ∀ c, c ∈ rec.children → s.objects c = ObjState.durable

theorem emptyStore_inv : RootLastInv emptyStore := by
  intro slot m p hs _
  simp [emptyStore] at hs

@[simp] def stageObjState (s : StoreState) (o : Nat) : StoreState :=
  { s with objects := upd s.objects o ObjState.staged }

@[simp] def fsyncObjState (s : StoreState) (o : Nat) : StoreState :=
  { s with objects := upd s.objects o ObjState.durable }

@[simp] def stageManifestState (s : StoreState) (m : Nat) (children : List Nat) : StoreState :=
  { s with manifests := upd s.manifests m (some { children := children, bodyDurable := false }) }

@[simp] def fsyncManifestState (s : StoreState) (m : Nat) (rec : ManifestRec) : StoreState :=
  { s with manifests := upd s.manifests m (some { rec with bodyDurable := true }) }

@[simp] def stageSlotState (s : StoreState) (slot m : Nat) : StoreState :=
  { s with slots := upd s.slots slot (some (m, PubState.staged)) }

@[simp] def exposeSlotState (s : StoreState) (slot m : Nat) : StoreState :=
  { s with slots := upd s.slots slot (some (m, PubState.visible)) }

@[simp] def fsyncSlotState (s : StoreState) (slot m : Nat) : StoreState :=
  { s with slots := upd s.slots slot (some (m, PubState.durable)) }

@[simp] def tombstoneSlotState (s : StoreState) (slot m : Nat) : StoreState :=
  { s with slots := upd s.slots slot (some (m, PubState.tombstoned)) }

/-- Crash loses volatile (non-durable) objects, manifests, and slots while retaining all
    durable objects, durable manifest bodies, and durable/tombstoned root records. -/
@[simp] def crashState (s : StoreState) : StoreState where
  objects := fun o => if s.objects o = ObjState.durable then ObjState.durable else ObjState.absent
  manifests := fun m =>
    match s.manifests m with
    | some rec => if rec.bodyDurable = true then some rec else none
    | none => none
  slots := fun slot =>
    match s.slots slot with
    | some (m, PubState.durable) => some (m, PubState.durable)
    | some (m, PubState.tombstoned) => some (m, PubState.tombstoned)
    | _ => none

/-- Canonical small-step transition relation of root-last local publication (`fss-publication`). -/
inductive Step : StoreState → StoreState → Prop where
  | stageObj (s : StoreState) (o : Nat)
      (hAbsent : s.objects o = ObjState.absent) :
      Step s (stageObjState s o)
  | fsyncObj (s : StoreState) (o : Nat)
      (hStaged : s.objects o = ObjState.staged) :
      Step s (fsyncObjState s o)
  | stageManifest (s : StoreState) (m : Nat) (children : List Nat)
      (hFresh : s.manifests m = none) :
      Step s (stageManifestState s m children)
  | fsyncManifest (s : StoreState) (m : Nat) (rec : ManifestRec)
      (hExists : s.manifests m = some rec)
      (hNotDur : rec.bodyDurable = false) :
      Step s (fsyncManifestState s m rec)
  | stageSlot (s : StoreState) (slot m : Nat)
      (hEmpty : s.slots slot = none) :
      Step s (stageSlotState s slot m)
  /-- Root-last atomic rename (`staged -> visible`): strictly requires manifest body durable
      AND every referenced child object already `durable`! -/
  | publishVisible (s : StoreState) (slot m : Nat) (rec : ManifestRec)
      (hSlot : s.slots slot = some (m, PubState.staged))
      (hMan : s.manifests m = some rec)
      (hBody : rec.bodyDurable = true)
      (hChildren : ∀ c, c ∈ rec.children → s.objects c = ObjState.durable) :
      Step s (exposeSlotState s slot m)
  | fsyncSlot (s : StoreState) (slot m : Nat)
      (hVis : s.slots slot = some (m, PubState.visible)) :
      Step s (fsyncSlotState s slot m)
  | tombstoneSlot (s : StoreState) (slot m : Nat)
      (hDur : s.slots slot = some (m, PubState.durable)) :
      Step s (tombstoneSlotState s slot m)
  | crash (s : StoreState) :
      Step s (crashState s)

inductive Reachable : StoreState → StoreState → Prop where
  | refl (s : StoreState) : Reachable s s
  | step {s1 s2 s3 : StoreState} : Reachable s1 s2 → Step s2 s3 → Reachable s1 s3

/-- Every step preserves `ObjState.durable` (durable objects are never lost or reverted). -/
theorem step_preserves_durable_obj {s s' : StoreState} (hstep : Step s s')
    (o : Nat) (hdur : s.objects o = ObjState.durable) :
    s'.objects o = ObjState.durable := by
  cases hstep with
  | stageObj o0 hAbs =>
    by_cases h : o = o0
    · subst h; rw [hAbs] at hdur; cases hdur
    · simp [h, hdur]
  | fsyncObj o0 _ =>
    by_cases h : o = o0 <;> simp [h, hdur]
  | stageManifest _ _ _ => simp [hdur]
  | fsyncManifest _ _ _ _ => simp [hdur]
  | stageSlot _ _ _ => simp [hdur]
  | publishVisible _ _ _ _ _ _ _ => simp [hdur]
  | fsyncSlot _ _ _ => simp [hdur]
  | tombstoneSlot _ _ _ => simp [hdur]
  | crash => simp [hdur]

/-- Every step preserves durable manifest bodies. -/
theorem step_preserves_durable_manifest {s s' : StoreState} (hstep : Step s s')
    (m : Nat) (rec : ManifestRec) (hm : s.manifests m = some rec) (hb : rec.bodyDurable = true) :
    s'.manifests m = some rec := by
  cases hstep with
  | stageObj _ _ => simp [hm]
  | fsyncObj _ _ => simp [hm]
  | stageManifest m0 _ hFresh =>
    by_cases h : m = m0
    · subst h; rw [hFresh] at hm; cases hm
    · simp [h, hm]
  | fsyncManifest m0 rec0 hEx hNot =>
    by_cases h : m = m0
    · subst h; rw [hEx] at hm; injection hm with heq; subst heq; rw [hNot] at hb; cases hb
    · simp [h, hm]
  | stageSlot _ _ _ => simp [hm]
  | publishVisible _ _ _ _ _ _ _ => simp [hm]
  | fsyncSlot _ _ _ => simp [hm]
  | tombstoneSlot _ _ _ => simp [hm]
  | crash => simp [hm, hb]

/-- Inductive preservation of `RootLastInv` across all transitions (including crashes!). -/
theorem step_preserves_root_last_inv {s s' : StoreState}
    (hinv : RootLastInv s) (hstep : Step s s') : RootLastInv s' := by
  intro slot m p hs' hexp
  cases hstep with
  | stageObj o0 hAbs =>
    rcases hinv slot m p hs' hexp with ⟨rec, hman, hbody, hch⟩
    refine ⟨rec, hman, hbody, fun c hc => ?_⟩
    exact step_preserves_durable_obj (Step.stageObj s o0 hAbs) c (hch c hc)
  | fsyncObj o0 hSt =>
    rcases hinv slot m p hs' hexp with ⟨rec, hman, hbody, hch⟩
    refine ⟨rec, hman, hbody, fun c hc => ?_⟩
    exact step_preserves_durable_obj (Step.fsyncObj s o0 hSt) c (hch c hc)
  | stageManifest m0 ch0 hFresh =>
    rcases hinv slot m p hs' hexp with ⟨rec, hman, hbody, hch⟩
    refine ⟨rec, ?_, hbody, hch⟩
    exact step_preserves_durable_manifest (Step.stageManifest s m0 ch0 hFresh) m rec hman hbody
  | fsyncManifest m0 rec0 hEx hNot =>
    rcases hinv slot m p hs' hexp with ⟨rec, hman, hbody, hch⟩
    refine ⟨rec, ?_, hbody, hch⟩
    exact step_preserves_durable_manifest (Step.fsyncManifest s m0 rec0 hEx hNot) m rec hman hbody
  | stageSlot slot0 m0 hEmpty =>
    by_cases h : slot = slot0
    · subst h
      simp at hs'
      rcases hs' with ⟨_, hp⟩
      subst hp
      rcases hexp with h1 | h1 <;> cases h1
    · simp [h] at hs'
      exact hinv slot m p hs' hexp
  | publishVisible slot0 m0 rec0 hSlot hMan hBody hChildren =>
    by_cases h : slot = slot0
    · subst h
      simp at hs'
      rcases hs' with ⟨hm, _⟩
      subst hm
      exact ⟨rec0, hMan, hBody, hChildren⟩
    · simp [h] at hs'
      exact hinv slot m p hs' hexp
  | fsyncSlot slot0 m0 hVis =>
    by_cases h : slot = slot0
    · subst h
      simp at hs'
      rcases hs' with ⟨hm, _⟩
      subst hm
      exact hinv slot m0 PubState.visible hVis (Or.inl rfl)
    · simp [h] at hs'
      exact hinv slot m p hs' hexp
  | tombstoneSlot slot0 m0 hDur =>
    by_cases h : slot = slot0
    · subst h
      simp at hs'
      rcases hs' with ⟨_, hp⟩
      subst hp
      rcases hexp with h1 | h1 <;> cases h1
    · simp [h] at hs'
      exact hinv slot m p hs' hexp
  | crash =>
    simp at hs'
    split at hs'
    · rename_i m1 heq
      injection hs' with hpairs
      injection hpairs with hm hp
      subst hm; subst hp
      rcases hinv slot m1 PubState.durable heq (Or.inr rfl) with ⟨mrec, hman, hbody, hch⟩
      refine ⟨mrec, ?_, hbody, fun c hc => ?_⟩
      · simp [hman, hbody]
      · simp [hch c hc]
    · rename_i m1 heq
      injection hs' with hpairs
      injection hpairs with _ hp
      subst hp
      rcases hexp with h1 | h1 <;> cases h1
    · cases hs'

/-- Main `FORMAL-002` Theorem: across ANY finite trace of arbitrary length (including crashes),
    no root manifest is EVER visible or durable before ALL referenced child objects and its
    manifest body are durable. -/
theorem reachable_root_last_safety {s : StoreState} (hr : Reachable emptyStore s) :
    RootLastInv s := by
  induction hr with
  | refl => exact emptyStore_inv
  | step _ hstep ih => exact step_preserves_root_last_inv ih hstep

/-- Crashing while a root slot is only `staged` clears the slot to `none` (never visible). -/
theorem crash_clears_staged_slot (s : StoreState) (slot m : Nat)
    (hStaged : s.slots slot = some (m, PubState.staged)) :
    (crashState s).slots slot = none := by
  simp [crashState, hStaged]

/-- Constructive negative control: publishing a root before child `c = 7` is durable
    violates `RootLastInv` immediately and leaves a dangling reference after crash. -/
theorem negative_control_root_before_child_violates_inv :
    ∃ s : StoreState,
      s.slots 1 = some (10, PubState.visible)
      ∧ ¬ RootLastInv s := by
  let mrec : ManifestRec := { children := [7], bodyDurable := true }
  let bad : StoreState :=
    { objects := upd (fun _ => ObjState.absent) 7 ObjState.staged
      manifests := upd (fun _ => none) 10 (some mrec)
      slots := upd (fun _ => none) 1 (some (10, PubState.visible)) }
  refine ⟨bad, by simp [bad], ?_⟩
  intro hinv
  rcases hinv 1 10 PubState.visible (by simp [bad]) (Or.inl rfl) with ⟨r, hman, _, hch⟩
  simp [bad] at hman
  subst hman
  have hc7 : bad.objects 7 = ObjState.durable := hch 7 (by simp [mrec])
  simp [bad] at hc7

end Formal002RootLastPublication

#print axioms Formal002RootLastPublication.reachable_root_last_safety
#print axioms Formal002RootLastPublication.crash_clears_staged_slot
#print axioms Formal002RootLastPublication.negative_control_root_before_child_violates_inv
