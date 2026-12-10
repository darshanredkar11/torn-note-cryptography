/-
  TornNoteFormal.EntangledMesh
  Formal Specification of Torn Note v0.6.0 Entangled State-Vector Mesh, Readiness Hydration,
  Multi-Tenant Isolation & Klein-Gated Peer Admission (Gate M5):

  1. `psi_order_independent_convergence`: Commutative XOR accumulators over permuted active
     nullifier/decoy sets always converge to the identical `Psi_t` state vector.
  2. `hydration_guarantees_no_stale_spend`: Pre-hydration nodes reject spends (`503`); post-1-RTT
     hydration nodes deterministically reject every peer-spent nullifier without stale double-spend.
  3. `tenant_isolation_noninterference`: Transitions, surgical decoys, or floods on `Tenant t1`
     strictly preserve all state invariants of every distinct `Tenant t2 != t1`.
  4. `rogue_join_never_mutates_mesh_state`: Forged/replayed/mutated peer admission traps cleanly
     to `Orientation.Shadow`, discloses zero peers, and leaves both `routing_table` and
     `admission_state.registry` completely unmutated.
-/

import TornNoteFormal.KleinBottle

namespace TornNoteFormal.EntangledMesh

open TornNoteFormal.KleinBottle

/-- Associative & commutative XOR fold lemma over arbitrary permutations. -/
private theorem xor_foldl_left_comm (a b acc : Nat) :
    (acc ^^^ a) ^^^ b = (acc ^^^ b) ^^^ a := by
  rw [Nat.xor_assoc, Nat.xor_comm a b, ← Nat.xor_assoc]

theorem xor_foldl_perm (acc : Nat) :
    ∀ {l₁ l₂ : List Nat}, l₁.Perm l₂ → l₁.foldl (· ^^^ ·) acc = l₂.foldl (· ^^^ ·) acc
  | _, _, .nil => rfl
  | x :: _, _ :: _, .cons _ h => by
      simp only [List.foldl_cons]
      exact xor_foldl_perm (acc ^^^ x) h
  | a :: b :: t, _, .swap _ _ _ => by
      simp only [List.foldl_cons]
      rw [xor_foldl_left_comm a b acc]
  | _, _, .trans h₁ h₂ =>
      (xor_foldl_perm acc h₁).trans (xor_foldl_perm acc h₂)

structure PsiVector where
  epoch_t : Nat
  nullifier_xor : Nat
  decoy_xor : Nat
  crl_root : Nat
  deriving DecidableEq, Repr

def computePsi (epoch_t : Nat) (nullifiers decoys : List Nat) (crl_root : Nat) : PsiVector :=
  {
    epoch_t := epoch_t
    nullifier_xor := nullifiers.foldl (· ^^^ ·) 0
    decoy_xor := decoys.foldl (· ^^^ ·) 0
    crl_root := crl_root
  }

/-- Theorem 1 (Gate M5): Permuting the arrival/sync order of active nullifiers and surgical
    decoys always yields the identical `Psi_t` entangled state vector. -/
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
  · exact xor_foldl_perm 0 h_null
  · exact xor_foldl_perm 0 h_dec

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

def acceptSpend (m : MeshReplicaState) (eta : Nat) : Bool :=
  m.hydrated && !(m.registry eta)

/-- Theorem 2 (Gate M5): Before 1-RTT hydration completes, `acceptSpend` refuses all spends
    (`/readyz = 503`); once hydrated from a peer, any nullifier already spent on the peer is
    deterministically rejected (`false`). -/
theorem hydration_guarantees_no_stale_spend (m : MeshReplicaState) (eta : Nat) :
    (m.hydrated = false → acceptSpend m eta = false) ∧
    (m.peer_registry eta = true → acceptSpend (hydrateFromPeer m) eta = false) := by
  constructor
  · intro h_unhyd
    unfold acceptSpend
    simp [h_unhyd]
  · intro h_peer
    unfold acceptSpend hydrateFromPeer
    simp [h_peer]

def MultiTenantState := Nat → KleinState

def stepTenant (st : MultiTenantState) (t : Nat) (inp : KleinInput) : MultiTenantState :=
  fun t' => if t' == t then (KleinBottle.transition (st t) inp).next_state else st t'

/-- Theorem 3 (Gate M5): Any state transition, bot twist, or surgical decoy on tenant `t₁`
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

/-- Theorem 4 (Gate M5): Any unauthorized / forged / replayed join request flips cleanly to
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
