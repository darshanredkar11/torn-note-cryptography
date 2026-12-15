/-
  TornNoteFormal.SurgicalRevocation
  Formal Specification of Bounded-Window Surgical Leaf Decoys & Pre-Expired Single-Pass Revocation (v1.0.0):

  1. STARK-bound `provenNoteJ` + server-authoritative `deriveLeafAddr` (`GAP-002`):
     Even if a client omits or spoofs a header (`clientHintAddr`), `SurgicalDecoyTable` is evaluated
     strictly against `deriveLeafAddr sub.expectedAud sub.expectedRouteScope sub.submittedEpoch sub.provenNoteJ`.
  2. `surgical_decoy_preserves_siblings`: Decoying `target` leaves all sibling leaves
     (`serverAuthoritativeAddr sub ≠ target`) completely unaffected.
  3. `decoyed_leaf_flips_to_shadow_without_registry_write`: Any decoyed leaf flips to
     `Orientation.Shadow` at `http_status = 200` with zero mutation to `klein.registry`.
  4. `client_header_spoof_or_omission_cannot_bypass_decoy`: Omitting or spoofing `clientHintAddr`
     never alters transition orientation or bypasses `SurgicalDecoyTable`.
  5. `single_pass_leaf_pre_expired_after_spend`: Any `Real` spend burns `eta`, forcing
     subsequent replays with the same `eta` onto `Orientation.Shadow`.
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

/-- Server-authoritative address derivation bound directly to verified STARK `(epoch, provenNoteJ)`. -/
def deriveLeafAddr (aud routeScope epoch provenNoteJ : Nat) : LeafAddr :=
  { aud := aud, routeScope := routeScope, epoch := epoch, leafIdx := provenNoteJ }

structure SurgicalState where
  klein : KleinState
  decoyTable : LeafAddr → Bool
  activeWindowMin : Nat
  activeWindowMax : Nat

structure LeafSubmission where
  provenNoteJ : Nat
  submittedEpoch : Nat
  expectedAud : Nat
  expectedRouteScope : Nat
  clientHintAddr : Option LeafAddr
  singlePassTtl : Nat
  vp : KleinInput
  deriving DecidableEq, Repr

def serverAuthoritativeAddr (sub : LeafSubmission) : LeafAddr :=
  deriveLeafAddr sub.expectedAud sub.expectedRouteScope sub.submittedEpoch sub.provenNoteJ

structure SurgicalTransition where
  http_status : Nat
  orientation : Orientation
  next_state : SurgicalState

def decoyLeaf (s : SurgicalState) (target : LeafAddr) : SurgicalState :=
  { s with decoyTable := fun a => if a == target then true else s.decoyTable a }

/-- Evaluates decoy membership strictly against `serverAuthoritativeAddr sub`
    (client hint headers are ignored for revocation gating, matching `GAP-002`). -/
def isHealthyLeaf (s : SurgicalState) (sub : LeafSubmission) : Bool :=
  (sub.singlePassTtl == 1) &&
  decide (s.activeWindowMin ≤ sub.submittedEpoch) &&
  decide (sub.submittedEpoch ≤ s.activeWindowMax) &&
  !(s.decoyTable (serverAuthoritativeAddr sub)) &&
  !(s.klein.registry sub.vp.eta)

def transitionSurgical (s : SurgicalState) (sub : LeafSubmission) : SurgicalTransition :=
  if isHealthyLeaf s sub then
    let res := transition s.klein sub.vp
    { http_status := 200, orientation := res.orientation, next_state := { s with klein := res.next_state } }
  else
    { http_status := 200, orientation := .Shadow, next_state := s }

/-- **Theorem 1 (`surgical_decoy_preserves_siblings`):**
    Surgically decoying `target` never touches any healthy sibling leaf (`serverAuthoritativeAddr sub ≠ target`)
    under the same batch/tree, preserving both decoy lookup status and transition orientation. -/
theorem surgical_decoy_preserves_siblings (s : SurgicalState) (target : LeafAddr)
    (sub : LeafSubmission) (hSib : serverAuthoritativeAddr sub ≠ target) :
    (decoyLeaf s target).decoyTable (serverAuthoritativeAddr sub) =
      s.decoyTable (serverAuthoritativeAddr sub) ∧
    (transitionSurgical (decoyLeaf s target) sub).orientation =
      (transitionSurgical s sub).orientation := by
  have hNeq : (serverAuthoritativeAddr sub == target) = false := beq_false_of_ne hSib
  have hDec : (decoyLeaf s target).decoyTable (serverAuthoritativeAddr sub) =
      s.decoyTable (serverAuthoritativeAddr sub) := by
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
    (sub : LeafSubmission) (hDecoy : s.decoyTable (serverAuthoritativeAddr sub) = true) :
    (transitionSurgical s sub).http_status = 200 ∧
    (transitionSurgical s sub).orientation = .Shadow ∧
    (transitionSurgical s sub).next_state.klein.registry = s.klein.registry := by
  have hNotHealthy : isHealthyLeaf s sub = false := by
    simp [isHealthyLeaf, hDecoy]
  rw [transitionSurgical, hNotHealthy]
  simp

/-- **Theorem 3 (`client_header_spoof_or_omission_cannot_bypass_decoy`, `GAP-002`):**
    Changing `clientHintAddr` between `none` and any spoofed `LeafAddr` has zero effect on
    `isHealthyLeaf` or `transitionSurgical`, so decoyed leaves cannot be bypassed by omitting or
    forging client headers. -/
theorem client_header_spoof_or_omission_cannot_bypass_decoy
    (s : SurgicalState) (sub : LeafSubmission) (hint1 hint2 : Option LeafAddr) :
    (transitionSurgical s { sub with clientHintAddr := hint1 }).orientation =
      (transitionSurgical s { sub with clientHintAddr := hint2 }).orientation ∧
    (s.decoyTable (serverAuthoritativeAddr sub) = true →
      (transitionSurgical s { sub with clientHintAddr := hint1 }).orientation = .Shadow) := by
  constructor
  · simp [transitionSurgical, isHealthyLeaf, serverAuthoritativeAddr]
  · intro hDecoy
    exact (decoyed_leaf_flips_to_shadow_without_registry_write s
      { sub with clientHintAddr := hint1 } hDecoy).2.1

/-- **Theorem 4 (`single_pass_leaf_pre_expired_after_spend`):**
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

end TornNoteFormal.SurgicalRevocation
