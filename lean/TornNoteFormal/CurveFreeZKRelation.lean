/-
  TornNoteFormal.CurveFreeZKRelation
  Post-quantum v0.2.0 curve-free ZK relation over the 64-bit Goldilocks field
  (p = 2^64 - 2^32 + 1) and Poseidon2 symmetric key derivation:

  1. Zero elliptic curves (eliminates BN254 pairings and BabyJubjub points).
  2. Canonical 4-limb Goldilocks encoding (`limb < goldilocksPrime`) eliminating wrap-around aliasing.
  3. Non-zero secret-scalar guard (`NonZeroVec4`) preventing trivial zero-secret keys.
  4. Domain-separated `K_N = H_key(DOMAIN_KEY, x, zA, zB, noteId, batchId)` and `batchId`-scoped
     nullifier binding (`nullifier_binds_secrets_pq`, `same_note_distinct_tx_same_nullifier_pq`).
-/

namespace TornNoteFormal.CurveFreeZKRelation

/-! ## 1. 64-Bit Goldilocks Field Canonical Limb Bounds -/

def goldilocksPrime : Nat := 2 ^ 64 - 2 ^ 32 + 1

theorem goldilocksPrime_value : goldilocksPrime = 18446744069414584321 := by
  decide

structure GoldilocksVec4 where
  l0 : Nat
  l1 : Nat
  l2 : Nat
  l3 : Nat
  deriving DecidableEq, Repr

def CanonicalLimb (x : Nat) : Prop := x < goldilocksPrime

def CanonicalVec4 (v : GoldilocksVec4) : Prop :=
  CanonicalLimb v.l0 ∧ CanonicalLimb v.l1 ∧ CanonicalLimb v.l2 ∧ CanonicalLimb v.l3

def NonZeroVec4 (v : GoldilocksVec4) : Prop :=
  ¬ (v.l0 = 0 ∧ v.l1 = 0 ∧ v.l2 = 0 ∧ v.l3 = 0)

def ValidPQSecret (v : GoldilocksVec4) : Prop :=
  CanonicalVec4 v ∧ NonZeroVec4 v

theorem canonical_limb_no_wrap_alias {a b : Nat}
    (ha : CanonicalLimb a) (hb : CanonicalLimb b)
    (hmod : a % goldilocksPrime = b % goldilocksPrime) : a = b := by
  rw [Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb] at hmod
  exact hmod

theorem canonical_vec4_no_wrap_alias {u v : GoldilocksVec4}
    (hu : CanonicalVec4 u) (hv : CanonicalVec4 v)
    (hm0 : u.l0 % goldilocksPrime = v.l0 % goldilocksPrime)
    (hm1 : u.l1 % goldilocksPrime = v.l1 % goldilocksPrime)
    (hm2 : u.l2 % goldilocksPrime = v.l2 % goldilocksPrime)
    (hm3 : u.l3 % goldilocksPrime = v.l3 % goldilocksPrime) :
    u = v := by
  cases u; cases v
  simp only [CanonicalVec4] at hu hv
  have e0 := canonical_limb_no_wrap_alias hu.1 hv.1 hm0
  have e1 := canonical_limb_no_wrap_alias hu.2.1 hv.2.1 hm1
  have e2 := canonical_limb_no_wrap_alias hu.2.2.1 hv.2.2.1 hm2
  have e3 := canonical_limb_no_wrap_alias hu.2.2.2 hv.2.2.2 hm3
  subst e0; subst e1; subst e2; subst e3
  rfl

theorem zero_vec4_rejected : ¬ ValidPQSecret ⟨0, 0, 0, 0⟩ := by
  intro ⟨_, hnz⟩
  exact hnz ⟨rfl, rfl, rfl, rfl⟩

/-! ## 2. Curve-Free Hash-Based Key Derivation & STARK Statement -/

/-- Curve-free STARK configuration: uses ONLY hash primitives over Goldilocks vectors
    (zero elliptic-curve `Point` type and zero `baseMul` discrete-log operations). -/
structure CurveFreeZKConfig where
  Digest : Type
  hashKey : GoldilocksVec4 → GoldilocksVec4 → GoldilocksVec4 → GoldilocksVec4 → GoldilocksVec4 → Digest
  hashLeaf : Digest → GoldilocksVec4 → GoldilocksVec4 → Bool → Digest
  hashPair : Digest → Digest → Digest
  hashNullifier : Digest → GoldilocksVec4 → GoldilocksVec4 → Digest
  hashTx : Digest → GoldilocksVec4 → Digest → GoldilocksVec4 → Digest

structure CurveFreeWitness (C : CurveFreeZKConfig) where
  x : GoldilocksVec4
  zA : GoldilocksVec4
  zB : GoldilocksVec4
  noteId : GoldilocksVec4
  salt : GoldilocksVec4
  isTripwire : Bool
  siblings : List C.Digest
  pathBits : List Bool
  messageHash : GoldilocksVec4

structure CurveFreeStatement (C : CurveFreeZKConfig) where
  merkleRoot : C.Digest
  batchId : GoldilocksVec4
  nullifier : C.Digest
  txDigest : C.Digest

def merkleEvalPQ {C : CurveFreeZKConfig} (leaf : C.Digest)
    (siblings : List C.Digest) (bits : List Bool) : C.Digest :=
  (siblings.zip bits).foldl (fun cur (sib, b) =>
    if b then C.hashPair sib cur else C.hashPair cur sib) leaf

def pqNoteKey {C : CurveFreeZKConfig} (batchId : GoldilocksVec4) (w : CurveFreeWitness C) : C.Digest :=
  C.hashKey w.x w.zA w.zB w.noteId batchId

def pqNullifier {C : CurveFreeZKConfig} (batchId : GoldilocksVec4) (w : CurveFreeWitness C) : C.Digest :=
  C.hashNullifier (pqNoteKey batchId w) w.noteId batchId

/-- Complete curve-free spend relation: enforces canonical Goldilocks limbs and non-zero
    split secrets `(x, zA, zB)`, symmetric key derivation `K_N`, non-tripwire commitment,
    Merkle membership in `merkleRoot`, `batchId`-scoped nullifier, and `txDigest` binding. -/
def curveFreeRelation {C : CurveFreeZKConfig} (depth : Nat)
    (pub : CurveFreeStatement C) (w : CurveFreeWitness C) : Prop :=
  ValidPQSecret w.x ∧ ValidPQSecret w.zA ∧ ValidPQSecret w.zB ∧
  CanonicalVec4 w.noteId ∧ CanonicalVec4 w.salt ∧ CanonicalVec4 pub.batchId ∧
  w.isTripwire = false ∧
  w.siblings.length = depth ∧ w.pathBits.length = depth ∧
  let keyN := pqNoteKey pub.batchId w
  let leaf := C.hashLeaf keyN w.noteId w.salt w.isTripwire
  merkleEvalPQ leaf w.siblings w.pathBits = pub.merkleRoot ∧
  pqNullifier pub.batchId w = pub.nullifier ∧
  C.hashTx pub.merkleRoot pub.batchId pub.nullifier w.messageHash = pub.txDigest

/-- **Transaction-Independence Under Curve-Free Derivation**:
    Distinct transactions using the same note `(x, zA, zB, noteId)` in the same `batchId`
    deterministically yield the exact same public nullifier `eta`. -/
theorem same_note_distinct_tx_same_nullifier_pq {C : CurveFreeZKConfig} {depth : Nat}
    {pub₁ pub₂ : CurveFreeStatement C} {w₁ w₂ : CurveFreeWitness C}
    (hr₁ : curveFreeRelation depth pub₁ w₁)
    (hr₂ : curveFreeRelation depth pub₂ w₂)
    (hSameBatch : pub₁.batchId = pub₂.batchId)
    (hSameNote : w₁.x = w₂.x ∧ w₁.zA = w₂.zA ∧ w₁.zB = w₂.zB ∧ w₁.noteId = w₂.noteId) :
    pub₁.nullifier = pub₂.nullifier := by
  have h₁ : pqNullifier pub₁.batchId w₁ = pub₁.nullifier := hr₁.2.2.2.2.2.2.2.2.2.2.1
  have h₂ : pqNullifier pub₂.batchId w₂ = pub₂.nullifier := hr₂.2.2.2.2.2.2.2.2.2.2.1
  rcases hSameNote with ⟨hx, ha, hb, hid⟩
  rw [← h₁, ← h₂, hSameBatch]
  simp [pqNullifier, pqNoteKey, hx, ha, hb, hid]

/-- **Post-Quantum Secret & Batch Binding Soundness**:
    Under collision-resistant (`CRHF`) `hashNullifier` and `hashKey`, equal nullifiers
    uniquely bind split secrets `(x, zA, zB)`, `noteId`, and `batchId` without discrete-log
    assumptions. -/
theorem nullifier_binds_secrets_pq {C : CurveFreeZKConfig}
    (hInjKey : ∀ x₁ a₁ b₁ i₁ bt₁ x₂ a₂ b₂ i₂ bt₂,
      C.hashKey x₁ a₁ b₁ i₁ bt₁ = C.hashKey x₂ a₂ b₂ i₂ bt₂ →
      x₁ = x₂ ∧ a₁ = a₂ ∧ b₁ = b₂ ∧ i₁ = i₂ ∧ bt₁ = bt₂)
    (hInjNull : ∀ k₁ id₁ b₁ k₂ id₂ b₂,
      C.hashNullifier k₁ id₁ b₁ = C.hashNullifier k₂ id₂ b₂ →
      k₁ = k₂ ∧ id₁ = id₂ ∧ b₁ = b₂)
    {batch₁ batch₂ : GoldilocksVec4} {w₁ w₂ : CurveFreeWitness C}
    (hSameNull : pqNullifier batch₁ w₁ = pqNullifier batch₂ w₂) :
    w₁.x = w₂.x ∧ w₁.zA = w₂.zA ∧ w₁.zB = w₂.zB ∧
    w₁.noteId = w₂.noteId ∧ batch₁ = batch₂ := by
  simp only [pqNullifier, pqNoteKey] at hSameNull
  obtain ⟨hk, hid, hbat⟩ := hInjNull _ _ _ _ _ _ hSameNull
  obtain ⟨hx, ha, hb, _, _⟩ := hInjKey _ _ _ _ _ _ _ _ _ _ hk
  exact ⟨hx, ha, hb, hid, hbat⟩

/-- **Curve-Free Tripwire Exclusion**:
    Any valid STARK spend witness forces `w.isTripwire = false`, so presenting a hidden
    tripwire note against the normal STARK verifier relation is impossible. -/
theorem curve_free_relation_rejects_tripwire {C : CurveFreeZKConfig} {depth : Nat}
    {pub : CurveFreeStatement C} {w : CurveFreeWitness C}
    (htrip : w.isTripwire = true) :
    ¬ curveFreeRelation depth pub w := by
  intro hr
  have hfalse : w.isTripwire = false := hr.2.2.2.2.2.2.1
  rw [htrip] at hfalse
  cases hfalse

end TornNoteFormal.CurveFreeZKRelation
