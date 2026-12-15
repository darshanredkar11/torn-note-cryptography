/-
  TornNoteFormal.EntangledMesh
  Formal Specification of Torn Note v1.0.0 Entangled State-Vector Mesh, Readiness Hydration,
  Multi-Tenant Isolation & Klein-Gated Peer Admission (Gate M5 + GAP-020 / GAP-023):

  1. `psi_order_independent_convergence` & `psi_no_xor_cancellation_collision` (`GAP-020`):
     Canonical sorted unique set commitments eliminate XOR cancellation (`A ^^^ B = C ^^^ D`)
     while guaranteeing order-independent convergence across arbitrary permutations.
  2. `unhydrated_gates_all_v1_routes` & `hydration_guarantees_no_stale_spend` (`GAP-023`):
     Pre-hydration nodes return `503` across ALL `/v1/*` routes (`challenge`, `token`,
     `introspect`, `ext-authz`); post-hydration nodes deterministically reject peer-spent nullifiers.
  3. `tenant_isolation_noninterference`: Transitions on `Tenant t1` never touch `Tenant t2 != t1`.
  4. `rogue_join_never_mutates_mesh_state`: Forged/replayed peer admission traps to `Shadow`
     with zero peer disclosure or state mutation.
-/

import TornNoteFormal.KleinBottle

namespace TornNoteFormal.EntangledMesh

open TornNoteFormal.KleinBottle

/-- Insert into an ascending deduplicated list (`BTreeSet` canonicalization). -/
def insertSortedUnique (x : Nat) : List Nat → List Nat
  | [] => [x]
  | y :: ys =>
      if x < y then x :: y :: ys
      else if x = y then y :: ys
      else y :: insertSortedUnique x ys

private theorem insertSortedUnique_comm (a b : Nat) (xs : List Nat) :
    insertSortedUnique a (insertSortedUnique b xs) =
      insertSortedUnique b (insertSortedUnique a xs) := by
  induction xs with
  | nil =>
      by_cases h1 : a < b <;> by_cases h2 : a = b <;> by_cases h3 : b < a <;>
        simp [insertSortedUnique, h1, h2, h3] <;> omega
  | cons y ys ih =>
      by_cases hay : a < y <;> by_cases hae : a = y <;>
      by_cases hby : b < y <;> by_cases hbe : b = y <;>
      by_cases hab : a < b <;> by_cases haeb : a = b <;> by_cases hba : b < a <;>
        simp [insertSortedUnique, hay, hae, hby, hbe, hab, haeb, hba, ih] <;>
        try omega

def canonicalSortedSet : List Nat → List Nat
  | [] => []
  | x :: xs => insertSortedUnique x (canonicalSortedSet xs)

theorem canonicalSortedSet_perm :
    ∀ {l₁ l₂ : List Nat}, l₁.Perm l₂ → canonicalSortedSet l₁ = canonicalSortedSet l₂
  | _, _, .nil => rfl
  | x :: _, _ :: _, .cons _ h => by
      simp only [canonicalSortedSet]
      rw [canonicalSortedSet_perm h]
  | a :: b :: t, _, .swap _ _ _ => by
      simp only [canonicalSortedSet]
      exact insertSortedUnique_comm a b (canonicalSortedSet t)
  | _, _, .trans h₁ h₂ =>
      (canonicalSortedSet_perm h₁).trans (canonicalSortedSet_perm h₂)

structure PsiVector where
  epoch_t : Nat
  nullifier_merkle_leaves : List Nat
  decoy_merkle_leaves : List Nat
  crl_root : Nat
  deriving DecidableEq, Repr

/-- Collision-resistant canonical sorted-set commitment model of `compute_psi` (`GAP-020`). -/
def computePsi (epoch_t : Nat) (nullifiers decoys : List Nat) (crl_root : Nat) : PsiVector :=
  {
    epoch_t := epoch_t
    nullifier_merkle_leaves := canonicalSortedSet nullifiers
    decoy_merkle_leaves := canonicalSortedSet decoys
    crl_root := crl_root
  }

/-- **Theorem 1 (`psi_order_independent_convergence`):**
    Permuting the arrival/sync order of active nullifiers and surgical decoys always yields
    the identical canonical `Psi_t` state commitment. -/
theorem psi_order_independent_convergence
    (epoch_t : Nat)
    (nullifiers₁ nullifiers₂ decoys₁ decoys₂ : List Nat)
    (crl_root : Nat)
    (h_null : nullifiers₁.Perm nullifiers₂)
    (h_dec : decoys₁.Perm decoys₂) :
    computePsi epoch_t nullifiers₁ decoys₁ crl_root =
    computePsi epoch_t nullifiers₂ decoys₂ crl_root := by
  unfold computePsi
  congr 1
  · exact canonicalSortedSet_perm h_null
  · exact canonicalSortedSet_perm h_dec

/-- **Theorem 2 (`psi_no_xor_cancellation_collision`, `GAP-020`):**
    Explicit XOR-colliding nullifier sets (`1 ^^^ 2 = 3 = 3 ^^^ 0`) remain strictly
    distinct under `computePsi`. -/
theorem psi_no_xor_cancellation_collision (epoch_t crl_root : Nat) :
    (1 ^^^ 2 = 3 ^^^ 0) ∧
    computePsi epoch_t [1, 2] [] crl_root ≠ computePsi epoch_t [3, 0] [] crl_root := by
  refine ⟨by decide, ?_⟩
  intro hEq
  have hLeaves : canonicalSortedSet [1, 2] = canonicalSortedSet [3, 0] := by
    injection hEq
  revert hLeaves
  decide

inductive V1Route where
  | Challenge
  | Token
  | Introspect
  | EnvoyExtAuthz
  deriving DecidableEq, Repr

structure MeshReplicaState where
  hydrated : Bool
  epoch_t : Nat
  registry : Nat → Bool
  peer_registry : Nat → Bool

def hydrateFromPeer (m : MeshReplicaState) : MeshReplicaState :=
  { m with
    hydrated := true
    registry := fun eta => m.registry eta || m.peer_registry eta
  }

def routeV1Status (m : MeshReplicaState) (_route : V1Route) : Nat :=
  if m.hydrated then 200 else 503

def acceptSpend (m : MeshReplicaState) (eta : Nat) : Bool :=
  m.hydrated && !(m.registry eta)

/-- **Theorem 3 (`unhydrated_gates_all_v1_routes` & `hydration_guarantees_no_stale_spend`, `GAP-023`):**
    Before 1-RTT hydration completes, EVERY `/v1/*` route returns `503` and `acceptSpend` refuses
    all spends; once hydrated from a peer, any peer-spent nullifier is deterministically rejected. -/
theorem hydration_guarantees_no_stale_spend (m : MeshReplicaState) (eta : Nat) (route : V1Route) :
    (m.hydrated = false → routeV1Status m route = 503 ∧ acceptSpend m eta = false) ∧
    (m.peer_registry eta = true → acceptSpend (hydrateFromPeer m) eta = false) := by
  constructor
  · intro h_unhyd
    simp [routeV1Status, acceptSpend, h_unhyd]
  · intro h_peer
    simp [acceptSpend, hydrateFromPeer, h_peer]

def MultiTenantState := Nat → KleinState

def stepTenant (st : MultiTenantState) (t : Nat) (inp : KleinInput) : MultiTenantState :=
  fun t' => if t' == t then (KleinBottle.transition (st t) inp).next_state else st t'

/-- **Theorem 4 (`tenant_isolation_noninterference`):**
    Any state transition, bot twist, or surgical decoy on tenant `t₁`
    leaves every distinct tenant `t₂ ≠ t₁` bit-for-bit untouched. -/
theorem tenant_isolation_noninterference
    (st : MultiTenantState) (t₁ t₂ : Nat) (inp : KleinInput)
    (h_neq : t₁ ≠ t₂) :
    stepTenant st t₁ inp t₂ = st t₂ := by
  unfold stepTenant
  have h_beq : (t₂ == t₁) = false := beq_false_of_ne (Ne.symm h_neq)
  simp [h_beq]

structure MeshClusterNode where
  routing_table : Nat → Bool
  admission_state : KleinState

def admitPeer (node : MeshClusterNode) (peer : Nat) (inp : KleinInput) :
    MeshClusterNode × Orientation × Bool :=
  let res := KleinBottle.transition node.admission_state inp
  match res.orientation with
  | .Real =>
      ( {
          routing_table := fun p => if p == peer then true else node.routing_table p
          admission_state := res.next_state
        }
      , .Real
      , true )
  | .Shadow =>
      ( { node with admission_state := res.next_state }
      , .Shadow
      , false )

/-- **Theorem 5 (`rogue_join_never_mutates_mesh_state`):**
    Any unauthorized / forged / replayed join request flips cleanly to
    `Orientation.Shadow`, discloses zero peers (`false`), leaves `routing_table` identical, and
    never mutates `admission_state.registry`. -/
theorem rogue_join_never_mutates_mesh_state
    (node : MeshClusterNode) (peer : Nat) (inp : KleinInput)
    (h_bad : isAdmissibleSpend node.admission_state inp = false) :
    let out := admitPeer node peer inp
    out.2.1 = .Shadow ∧
    out.2.2 = false ∧
    out.1.routing_table = node.routing_table ∧
    out.1.admission_state.registry = node.admission_state.registry := by
  unfold admitPeer KleinBottle.transition
  simp [h_bad]

end TornNoteFormal.EntangledMesh
