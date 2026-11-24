/-!
  FORMAL-009 (`fss-x4a.1.23.9`): Privacy mask generation dominates remote-transfer authorization.

  Constructive zero-sorry Lean 4.32.0 proof of the FSS privacy-mask dominance invariant
  (`INV-020`, `INV-054`, `FSS-092`, `FSS-179`):
  - Every sensor maintains a monotonically increasing active privacy mask generation `activeGen`.
  - Every exportable media/evidence artifact carries an immutable `appliedMaskGen : Option Nat`
    (sealed at redaction/masking time; `none` = raw unmasked source).
  - Remote-transfer authorization (ATP export lease/grant) is ONLY admissible when:
      1. If `activeGen > 0` or `maskRequired = true`, the artifact carries `appliedMaskGen = some g`
         with `activeGen ≤ g`, AND
      2. Any monotonic upgrade `newGen > oldGen` IMMEDIATELY invalidates all active remote-transfer
         authorizations bound to older mask generations `g < newGen`.
  - Proves across arbitrary finite traces of mask updates, transfer authorizations, and revocations
    that NO live authorized remote transfer can EVER export an unmasked or stale-mask artifact.
-/

namespace Fss.Formal009

/-- Sensor privacy mask policy state. -/
structure SensorMaskPolicy where
  activeGen : Nat
  maskRequired : Bool
  deriving DecidableEq, Repr

/-- Content-addressed artifact descriptor submitted for remote ATP transfer. -/
structure ArtifactMeta where
  sensorId : Nat
  /-- `none` = raw unmasked source; `some g` = masked under exact privacy mask generation `g`. -/
  appliedMaskGen : Option Nat
  deriving DecidableEq, Repr

/-- Active remote-transfer authorization grant bound to a specific artifact & mask generation. -/
structure TransferGrant where
  grantId : Nat
  artifact : ArtifactMeta
  boundMaskGen : Nat
  active : Bool
  deriving DecidableEq, Repr

/-- Predicate: artifact satisfies the sensor's current privacy mask policy. -/
def MaskDominates (pol : SensorMaskPolicy) (art : ArtifactMeta) : Prop :=
  if pol.maskRequired ∨ pol.activeGen > 0 then
    match art.appliedMaskGen with
    | some g => pol.activeGen ≤ g
    | none => False
  else
    True

instance (pol : SensorMaskPolicy) (art : ArtifactMeta) : Decidable (MaskDominates pol art) := by
  unfold MaskDominates
  split
  · cases art.appliedMaskGen with
    | none => exact isFalse id
    | some g => exact inferInstance
  · exact isTrue trivial

/-- Whole privacy + transfer authorization state. -/
structure TransferPlaneState where
  policies : Nat → SensorMaskPolicy
  grants : List TransferGrant

/-- Initial empty transfer plane with no active grants. -/
def initState (initialPolicies : Nat → SensorMaskPolicy) : TransferPlaneState :=
  { policies := initialPolicies, grants := [] }

/-- Atomic transitions on the privacy-mask and remote-transfer plane. -/
inductive PlaneEvent where
  /-- Monotonically upgrade a sensor's privacy mask policy and invalidate stale grants. -/
  | upgradeMask (sensorId : Nat) (newGen : Nat) (requireMask : Bool)
  /-- Request a new remote-transfer grant; admitted ONLY if `MaskDominates` holds. -/
  | authorizeTransfer (grantId : Nat) (art : ArtifactMeta)
  /-- Explicitly revoke a transfer grant by ID. -/
  | revokeGrant (grantId : Nat)

/-- Monotonically upgraded policy for one sensor. -/
def upgradedPolicy (cur : SensorMaskPolicy) (newGen : Nat) (reqMask : Bool) : SensorMaskPolicy :=
  { activeGen := max cur.activeGen newGen, maskRequired := cur.maskRequired || reqMask }

/-- Invalidate a single grant if it targets `sensorId` and fails `MaskDominates newPol`. -/
def invalidateGrant (sensorId : Nat) (newPol : SensorMaskPolicy) (g : TransferGrant) : TransferGrant :=
  if g.artifact.sensorId = sensorId then
    if MaskDominates newPol g.artifact then g else { g with active := false }
  else
    g

/-- Deterministic state transition function. -/
def step (s : TransferPlaneState) (ev : PlaneEvent) : TransferPlaneState :=
  match ev with
  | .upgradeMask sid newGen reqMask =>
      let newPol := upgradedPolicy (s.policies sid) newGen reqMask
      { policies := fun k => if k = sid then newPol else s.policies k
      , grants := s.grants.map (invalidateGrant sid newPol) }
  | .authorizeTransfer gid art =>
      let pol := s.policies art.sensorId
      if MaskDominates pol art then
        let g : TransferGrant :=
          { grantId := gid, artifact := art, boundMaskGen := pol.activeGen, active := true }
        { s with grants := g :: s.grants }
      else
        s
  | .revokeGrant gid =>
      { s with grants := s.grants.map fun g =>
          if g.grantId = gid then { g with active := false } else g }

/-- Execute a finite trace of plane events. -/
def runTrace (s : TransferPlaneState) : List PlaneEvent → TransferPlaneState
  | [] => s
  | ev :: rest => runTrace (step s ev) rest

/-- **Privacy Dominance Safety Invariant:** Every active remote-transfer grant in `s.grants`
    strictly satisfies `MaskDominates` against its sensor's CURRENT active privacy mask policy. -/
def PlaneSafe (s : TransferPlaneState) : Prop :=
  ∀ g ∈ s.grants, g.active = true → MaskDominates (s.policies g.artifact.sensorId) g.artifact

theorem init_safe (p : Nat → SensorMaskPolicy) : PlaneSafe (initState p) := by
  intro g hg
  simp [initState] at hg

theorem invalidateGrant_artifact (sid : Nat) (pol : SensorMaskPolicy) (g : TransferGrant) :
    (invalidateGrant sid pol g).artifact = g.artifact := by
  unfold invalidateGrant
  by_cases hsid : g.artifact.sensorId = sid
  · by_cases hdom : MaskDominates pol g.artifact <;> simp [hsid, hdom]
  · simp [hsid]

theorem step_preserves_safe (s : TransferPlaneState) (ev : PlaneEvent) (hs : PlaneSafe s) :
    PlaneSafe (step s ev) := by
  cases ev with
  | upgradeMask sid newGen reqMask =>
      intro g hg hact
      simp [step] at hg
      rcases hg with ⟨g0, hg0, rfl⟩
      rw [invalidateGrant_artifact]
      by_cases hsid : g0.artifact.sensorId = sid
      · simp [step, hsid]
        by_cases hdom : MaskDominates (upgradedPolicy (s.policies sid) newGen reqMask) g0.artifact
        · exact hdom
        · simp [invalidateGrant, hsid, hdom] at hact
      · simp [step, hsid]
        have hact0 : g0.active = true := by simpa [invalidateGrant, hsid] using hact
        exact hs g0 hg0 hact0
  | authorizeTransfer gid art =>
      intro g hg hact
      by_cases hdom : MaskDominates (s.policies art.sensorId) art
      · simp [step, hdom] at hg ⊢
        rcases hg with rfl | hg0
        · exact hdom
        · exact hs g hg0 hact
      · simp [step, hdom] at hg ⊢
        exact hs g hg hact
  | revokeGrant gid =>
      intro g hg hact
      simp [step] at hg ⊢
      rcases hg with ⟨g0, hg0, rfl⟩
      by_cases hgid : g0.grantId = gid
      · simp [hgid] at hact
      · simp [hgid] at hact ⊢
        exact hs g0 hg0 hact

theorem runTrace_preserves_safe (s : TransferPlaneState) (tr : List PlaneEvent) (hs : PlaneSafe s) :
    PlaneSafe (runTrace s tr) := by
  induction tr generalizing s with
  | nil => exact hs
  | cons ev rest ih => exact ih (step s ev) (step_preserves_safe s ev hs)

/-- **MAIN THEOREM (FORMAL-009):** Across ANY finite trace of mask upgrades, transfer requests,
    and revocations, every active remote-transfer authorization strictly satisfies current
    privacy-mask generation dominance (`appliedMaskGen ≥ activeGen`). -/
theorem formal009_privacy_mask_dominates_remote_transfer
    (p : Nat → SensorMaskPolicy) (tr : List PlaneEvent) (g : TransferGrant)
    (hg : g ∈ (runTrace (initState p) tr).grants) (hact : g.active = true) :
    MaskDominates ((runTrace (initState p) tr).policies g.artifact.sensorId) g.artifact :=
  runTrace_preserves_safe (initState p) tr (init_safe p) g hg hact

/-- **Corollary 1 (Raw unmasked export refusal):** Whenever a sensor has `maskRequired = true`
    OR `activeGen > 0`, NO active remote-transfer grant may EVER carry `appliedMaskGen = none`. -/
theorem raw_unmasked_never_authorized
    (p : Nat → SensorMaskPolicy) (tr : List PlaneEvent) (g : TransferGrant)
    (hg : g ∈ (runTrace (initState p) tr).grants) (hact : g.active = true)
    (hreq : ((runTrace (initState p) tr).policies g.artifact.sensorId).maskRequired = true
            ∨ ((runTrace (initState p) tr).policies g.artifact.sensorId).activeGen > 0) :
    g.artifact.appliedMaskGen ≠ none := by
  have hdom := formal009_privacy_mask_dominates_remote_transfer p tr g hg hact
  intro hnone
  simp [MaskDominates, hreq, hnone] at hdom

/-- **Corollary 2 (Stale mask generation immediate invalidation):** Upgrading a sensor's
    privacy mask to `newGen` strictly greater than an artifact's `appliedMaskGen = some oldGen`
    immediately deactivates every grant carrying that stale artifact. -/
theorem mask_upgrade_invalidates_stale_grants
    (s : TransferPlaneState) (sid newGen oldGen : Nat) (reqMask : Bool)
    (hstrict : oldGen < newGen)
    (g : TransferGrant) (hg : g ∈ (step s (.upgradeMask sid newGen reqMask)).grants)
    (hsid : g.artifact.sensorId = sid) (hold : g.artifact.appliedMaskGen = some oldGen) :
    g.active = false := by
  simp [step] at hg
  rcases hg with ⟨g0, _, rfl⟩
  rw [invalidateGrant_artifact] at hsid hold
  have hnotdom : ¬ MaskDominates (upgradedPolicy (s.policies sid) newGen reqMask) g0.artifact := by
    unfold MaskDominates upgradedPolicy
    have hpos : max (s.policies sid).activeGen newGen > 0 := by omega
    simp [hpos, hold]
    omega
  simp [invalidateGrant, hsid, hnotdom]

/-- **Corollary 3 (Monotonic policy evolution):** `activeGen` is non-decreasing across every step. -/
theorem active_mask_generation_monotone (s : TransferPlaneState) (ev : PlaneEvent) (sid : Nat) :
    (s.policies sid).activeGen ≤ ((step s ev).policies sid).activeGen := by
  cases ev with
  | upgradeMask k newGen req =>
      by_cases h : sid = k
      · subst h; simp [step, upgradedPolicy]
        exact Nat.le_max_left _ _
      · simp [step, h]
  | authorizeTransfer gid art =>
      by_cases hdom : MaskDominates (s.policies art.sensorId) art <;> simp [step, hdom]
  | revokeGrant gid =>
      simp [step]

#print axioms formal009_privacy_mask_dominates_remote_transfer
#print axioms raw_unmasked_never_authorized
#print axioms mask_upgrade_invalidates_stale_grants
#print axioms active_mask_generation_monotone

end Fss.Formal009
