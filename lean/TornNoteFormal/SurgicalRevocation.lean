/-
  TornNoteFormal.SurgicalRevocation
  Formal Specification of Zero-CRL Surgical Leaf Decoys & Pre-Expired Single-Pass Revocation (v0.5.0):

  1. Address-blind leaf carrier (`LeafAddr`, `LeafSubmission`) containing strictly its own
     `(aud, routeScope, epoch, leafIdx)` and `singlePassTtl = 1` (pre-expired on observation).
  2. `surgical_decoy_preserves_siblings`: Decoying `target` leaves all sibling leaves
     (`claimedAddr ≠ target`) and their transition outcomes completely unaffected.
  3. `decoyed_leaf_flips_to_shadow_without_registry_write`: Any decoyed leaf flips to
     `Orientation.Shadow` at `http_status = 200` with zero mutation to `klein.registry`.
  4. `single_pass_leaf_pre_expired_after_spend`: Any `Real` spend burns `eta`, forcing
     subsequent replays with the same `eta` (or wrong TTL / out-of-window leaves) onto
     `Orientation.Shadow` without mutating `klein.registry`.
  5. `address_blind_scope_isolation`: Presenting a leaf outside its bound `(aud, routeScope)`
     flips cleanly to `Orientation.Shadow` with zero `klein.registry` writes.
-/

import TornNoteFormal.KleinBottle

namespace TornNoteFormal.SurgicalRevocation

open TornNoteFormal.KleinBottle

structure LeafAddr where
  aud : Nat
  routeScope : Nat
  epoch : Nat
  leafIdx : Nat
  deriving DecidableEq, Repr

structure SurgicalState where
  klein : KleinState
  decoyTable : LeafAddr → Bool
  activeWindowMin : Nat
  activeWindowMax : Nat

structure LeafSubmission where
  claimedAddr : LeafAddr
  expectedAud : Nat
  expectedRouteScope : Nat
  singlePassTtl : Nat
  vp : KleinInput
  deriving DecidableEq, Repr

structure SurgicalTransition where
  http_status : Nat
  orientation : Orientation
  next_state : SurgicalState

def decoyLeaf (s : SurgicalState) (target : LeafAddr) : SurgicalState :=
  { s with decoyTable := fun a => if a == target then true else s.decoyTable a }

def isHealthyLeaf (s : SurgicalState) (sub : LeafSubmission) : Bool :=
  (sub.singlePassTtl == 1) &&
  decide (s.activeWindowMin ≤ sub.claimedAddr.epoch) &&
  decide (sub.claimedAddr.epoch ≤ s.activeWindowMax) &&
  (sub.claimedAddr.aud == sub.expectedAud) &&
  (sub.claimedAddr.routeScope == sub.expectedRouteScope) &&
  !(s.decoyTable sub.claimedAddr) &&
  !(s.klein.registry sub.vp.eta)

def transitionSurgical (s : SurgicalState) (sub : LeafSubmission) : SurgicalTransition :=
  if isHealthyLeaf s sub then
    let res := transition s.klein sub.vp
    { http_status := 200, orientation := res.orientation, next_state := { s with klein := res.next_state } }
  else
    { http_status := 200, orientation := .Shadow, next_state := s }

/-- **Theorem 1 (`surgical_decoy_preserves_siblings`):**
    Surgically decoying `target` never touches any healthy sibling leaf (`claimedAddr ≠ target`)
    under the same batch/tree, preserving both decoy lookup status and transition orientation. -/
theorem surgical_decoy_preserves_siblings (s : SurgicalState) (target : LeafAddr)
    (sub : LeafSubmission) (hSib : sub.claimedAddr ≠ target) :
    (decoyLeaf s target).decoyTable sub.claimedAddr = s.decoyTable sub.claimedAddr ∧
    (transitionSurgical (decoyLeaf s target) sub).orientation =
      (transitionSurgical s sub).orientation := by
  have hNeq : (sub.claimedAddr == target) = false := beq_false_of_ne hSib
  have hDec : (decoyLeaf s target).decoyTable sub.claimedAddr = s.decoyTable sub.claimedAddr := by
    simp only [decoyLeaf, hNeq]
    rfl
  have hHealthy : isHealthyLeaf (decoyLeaf s target) sub = isHealthyLeaf s sub := by
    simp only [isHealthyLeaf, hDec]
    rfl
  refine ⟨hDec, ?_⟩
  rw [transitionSurgical, transitionSurgical, hHealthy]
  cases isHealthyLeaf s sub <;> rfl

/-- **Theorem 2 (`decoyed_leaf_flips_to_shadow_without_registry_write`):**
    A surgically decoyed leaf flips deterministically to `Orientation.Shadow` with
    `http_status = 200` and zero mutations to `klein.registry`. -/
theorem decoyed_leaf_flips_to_shadow_without_registry_write (s : SurgicalState)
    (sub : LeafSubmission) (hDecoy : s.decoyTable sub.claimedAddr = true) :
    (transitionSurgical s sub).http_status = 200 ∧
    (transitionSurgical s sub).orientation = .Shadow ∧
    (transitionSurgical s sub).next_state.klein.registry = s.klein.registry := by
  have hNotHealthy : isHealthyLeaf s sub = false := by
    simp [isHealthyLeaf, hDecoy]
  rw [transitionSurgical, hNotHealthy]
  simp

/-- **Theorem 3 (`single_pass_leaf_pre_expired_after_spend`):**
    Once a single-pass leaf authenticates on `Orientation.Real`, any subsequent replay
    carrying the same nullifier (`sub2.vp.eta = sub1.vp.eta`) in `next_state` flips
    to `Orientation.Shadow` without mutating `klein.registry`. -/
theorem single_pass_leaf_pre_expired_after_spend (s : SurgicalState)
    (sub1 sub2 : LeafSubmission)
    (hReal : (transitionSurgical s sub1).orientation = .Real)
    (hSameEta : sub2.vp.eta = sub1.vp.eta) :
    (transitionSurgical (transitionSurgical s sub1).next_state sub2).http_status = 200 ∧
    (transitionSurgical (transitionSurgical s sub1).next_state sub2).orientation = .Shadow ∧
    (transitionSurgical (transitionSurgical s sub1).next_state sub2).next_state.klein.registry =
      (transitionSurgical s sub1).next_state.klein.registry := by
  have hHealthy1 : isHealthyLeaf s sub1 = true := by
    cases hEq : isHealthyLeaf s sub1
    · simp [transitionSurgical, hEq] at hReal
    · rfl
  have hRealKlein : (transition s.klein sub1.vp).orientation = .Real := by
    simpa [transitionSurgical, hHealthy1] using hReal
  have hAdm1 : isAdmissibleSpend s.klein sub1.vp = true := by
    cases hEq : isAdmissibleSpend s.klein sub1.vp
    · simp [transition, hEq] at hRealKlein
    · rfl
  have hBurned : (transitionSurgical s sub1).next_state.klein.registry sub2.vp.eta = true := by
    simp [transitionSurgical, hHealthy1, transition, hAdm1, hSameEta]
  have hNotHealthy2 : isHealthyLeaf (transitionSurgical s sub1).next_state sub2 = false := by
    simp [isHealthyLeaf, hBurned]
  rw [transitionSurgical, hNotHealthy2]
  simp

/-- **Theorem 4 (`address_blind_scope_isolation`):**
    Presenting a leaf whose address fails either `aud` or `routeScope` binding flips silently
    to `Orientation.Shadow` (`http_status = 200`) with zero `klein.registry` writes. -/
theorem address_blind_scope_isolation (s : SurgicalState) (sub : LeafSubmission)
    (hMismatch : sub.claimedAddr.aud ≠ sub.expectedAud ∨
      sub.claimedAddr.routeScope ≠ sub.expectedRouteScope) :
    (transitionSurgical s sub).http_status = 200 ∧
    (transitionSurgical s sub).orientation = .Shadow ∧
    (transitionSurgical s sub).next_state.klein.registry = s.klein.registry := by
  have hNotHealthy : isHealthyLeaf s sub = false := by
    rcases hMismatch with hAud | hRoute
    · have hFalse : (sub.claimedAddr.aud == sub.expectedAud) = false := beq_false_of_ne hAud
      simp [isHealthyLeaf, hFalse]
    · have hFalse : (sub.claimedAddr.routeScope == sub.expectedRouteScope) = false :=
        beq_false_of_ne hRoute
      simp [isHealthyLeaf, hFalse]
  rw [transitionSurgical, hNotHealthy]
  simp

end TornNoteFormal.SurgicalRevocation
