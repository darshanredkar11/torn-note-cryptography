/-
  TornNoteFormal.Merkle
  Formal mathematical validation of Torn Note's Merkle tree constructions,
  encoding injectivity, odd-leaf duplication semantics, and Circom selector soundness.
-/

import Std.Tactic.BVDecide

namespace TornNoteFormal.Merkle

/-! ## 1. Length-Prefixed Encoding vs. Raw Concatenation -/

/-- Encode a natural number `< 2^32` as 4 big-endian bytes, matching `zk/reference.js`
    and `TransactionEnvelopeV1` / `NoteAuthorizationEnvelopeV1` (`DataOutputStream.writeInt`). -/
def natToBE4 (n : Nat) : List UInt8 :=
  [ UInt8.ofNat (n / 2 ^ 24)
  , UInt8.ofNat (n / 2 ^ 16)
  , UInt8.ofNat (n / 2 ^ 8)
  , UInt8.ofNat n ]

theorem natToBE4_length (n : Nat) : (natToBE4 n).length = 4 := rfl

theorem natToBE4_injective {a b : Nat} (ha : a < 2 ^ 32) (hb : b < 2 ^ 32)
    (heq : natToBE4 a = natToBE4 b) : a = b := by
  have h0 : (natToBE4 a)[0]! = (natToBE4 b)[0]! := by rw [heq]
  have h1 : (natToBE4 a)[1]! = (natToBE4 b)[1]! := by rw [heq]
  have h2 : (natToBE4 a)[2]! = (natToBE4 b)[2]! := by rw [heq]
  have h3 : (natToBE4 a)[3]! = (natToBE4 b)[3]! := by rw [heq]
  simp only [natToBE4, List.getElem!_cons_zero, List.getElem!_cons_succ] at h0 h1 h2 h3
  have m0 := congrArg UInt8.toNat h0
  have m1 := congrArg UInt8.toNat h1
  have m2 := congrArg UInt8.toNat h2
  have m3 := congrArg UInt8.toNat h3
  simp at m0 m1 m2 m3
  omega

/-- Length-prefixed encoding of a byte sequence (`uint32_be(len) || bytes`). -/
def encodePart (bs : List UInt8) : List UInt8 :=
  natToBE4 bs.length ++ bs

theorem list_append_eq_of_prefix_length {α : Type} {a b r1 r2 : List α}
    (hlen : a.length = b.length) (h : a ++ r1 = b ++ r2) : a = b ∧ r1 = r2 := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => exact ⟨rfl, h⟩
    | cons _ _ => simp at hlen
  | cons x xs ih =>
    cases b with
    | nil => simp at hlen
    | cons y ys =>
      simp only [List.length_cons, Nat.succ.injEq] at hlen
      simp only [List.cons_append, List.cons.injEq] at h
      obtain ⟨rfl, hrest⟩ := h
      obtain ⟨hxs, hr⟩ := ih hlen hrest
      exact ⟨congrArg (x :: ·) hxs, hr⟩

theorem encodePart_prefix_injective {a b r1 r2 : List UInt8}
    (ha : a.length < 2 ^ 32) (hb : b.length < 2 ^ 32)
    (h : encodePart a ++ r1 = encodePart b ++ r2) : a = b ∧ r1 = r2 := by
  simp only [encodePart, List.append_assoc] at h
  have hlen4 : (natToBE4 a.length).length = (natToBE4 b.length).length := by simp [natToBE4_length]
  obtain ⟨hbe, hrest⟩ := list_append_eq_of_prefix_length hlen4 h
  have hlen : a.length = b.length := natToBE4_injective ha hb hbe
  exact list_append_eq_of_prefix_length hlen hrest

/-- Encode a fixed-arity tuple of byte slices by concatenating length-prefixed parts. -/
def encodeTuple (parts : List (List UInt8)) : List UInt8 :=
  parts.foldr (fun p acc => encodePart p ++ acc) []

/-- Length-prefixed tuple encoding is injective on fixed-arity tuples of `< 2^32` byte strings.
    This validates `zk/reference.js` `H(...)` and `TransactionEnvelopeV1` / `NoteAuthorizationEnvelopeV1`. -/
theorem encodeTuple_injective {ps qs : List (List UInt8)}
    (hlen : ps.length = qs.length)
    (hps : ∀ p ∈ ps, p.length < 2 ^ 32)
    (hqs : ∀ q ∈ qs, q.length < 2 ^ 32)
    (heq : encodeTuple ps = encodeTuple qs) : ps = qs := by
  induction ps generalizing qs with
  | nil =>
    cases qs with
    | nil => rfl
    | cons _ _ => simp at hlen
  | cons p ps ih =>
    cases qs with
    | nil => simp at hlen
    | cons q qs =>
      simp only [List.length_cons, Nat.succ.injEq] at hlen
      simp only [encodeTuple, List.foldr_cons] at heq
      have hp := hps p (by simp)
      have hq := hqs q (by simp)
      obtain ⟨rfl, htail⟩ := encodePart_prefix_injective hp hq heq
      have hps' : ∀ x ∈ ps, x.length < 2 ^ 32 := fun x hx => hps x (by simp [hx])
      have hqs' : ∀ x ∈ qs, x.length < 2 ^ 32 := fun x hx => hqs x (by simp [hx])
      exact congrArg (p :: ·) (ih hlen hps' hqs' htail)

/-- In contrast to `encodeTuple`, raw concatenation (`node/index.js` and `TornNote.java` v1
    `H(LEAF, id, a, b)`) is NOT injective unless field lengths are fixed externally. -/
def rawConcat (parts : List (List UInt8)) : List UInt8 :=
  parts.foldr (fun p acc => p ++ acc) []

theorem rawConcat_not_injective :
    ∃ a1 b1 a2 b2 : List UInt8,
      (a1, b1) ≠ (a2, b2) ∧ rawConcat [a1, b1] = rawConcat [a2, b2] := by
  refine ⟨[1, 2], [3], [1], [2, 3], ?_, ?_⟩
  · decide
  · rfl

/-! ## 2. Binary Merkle Tree with Odd-Leaf Duplication (`node/index.js`, `TornNote.java`, `zk/reference.js`) -/

inductive Side where
  | L
  | R
  deriving DecidableEq, Repr

structure ProofStep (Hash : Type) where
  side : Side
  hash : Hash
  deriving DecidableEq, Repr

/-- One Merkle level compression matching:
    `for (i = 0; i < l.length; i += 2) next.push(H(l[i], l[i+1] ?? l[i]))` -/
def pairStep {Hash : Type} (h : Hash → Hash → Hash) : List Hash → List Hash
  | [] => []
  | [x] => [h x x]
  | x :: y :: rest => h x y :: pairStep h rest

theorem pairStep_length_le {Hash : Type} (h : Hash → Hash → Hash) (xs : List Hash) :
    (pairStep h xs).length ≤ xs.length := by
  match xs with
  | [] => simp [pairStep]
  | [x] => simp [pairStep]
  | x :: y :: rest =>
    simp only [pairStep, List.length_cons]
    have ih := pairStep_length_le h rest
    omega

theorem pairStep_length_lt {Hash : Type} (h : Hash → Hash → Hash) (xs : List Hash)
    (hlen : 2 ≤ xs.length) : (pairStep h xs).length < xs.length := by
  match xs with
  | [] => simp at hlen
  | [_] => simp at hlen
  | x :: y :: rest =>
    simp only [pairStep, List.length_cons]
    have ih := pairStep_length_le h rest
    omega

theorem pairStep_nonempty {Hash : Type} (h : Hash → Hash → Hash) (xs : List Hash)
    (hne : xs ≠ []) : pairStep h xs ≠ [] := by
  match xs with
  | [] => contradiction
  | [_] => simp [pairStep]
  | _ :: _ :: _ => simp [pairStep]

/-- Compute Merkle root over a non-empty list of leaves using pairwise `pairStep`. -/
def merkleRoot {Hash : Type} (h : Hash → Hash → Hash) (xs : List Hash) : Option Hash :=
  match xs with
  | [] => none
  | [r] => some r
  | x :: y :: rest =>
    let next := pairStep h (x :: y :: rest)
    merkleRoot h next
termination_by xs.length
decreasing_by
  exact pairStep_length_lt h (x :: y :: rest) (by simp)

/-- Verify a Merkle inclusion path against an expected root. -/
def verifyMerkle {Hash : Type} [BEq Hash] (h : Hash → Hash → Hash)
    (leaf : Hash) (proof : List (ProofStep Hash)) (root : Hash) : Bool :=
  let final := proof.foldl (fun cur step =>
    match step.side with
    | Side.L => h step.hash cur
    | Side.R => h cur step.hash) leaf
  final == root

/-- **Validation Finding 1 (Odd-Leaf Duplication Ambiguity)**:
    In `node/index.js`, `TornNote.java`, and `zk/reference.js`, duplicating the odd trailing
    node yields an identical Merkle root for `[a, b, c]` and `[a, b, c, c]`.
    This proves why `InventoryManifest` MUST authenticate `noteCount` and the verifier MUST
    enforce `index < noteCount` (as `AuthorizationVerifier.java` does, while `node/index.js`
    `verifyMerkle` omits `noteCount`). -/
theorem odd_leaf_duplication_root_collision {Hash : Type} (h : Hash → Hash → Hash)
    (a b c : Hash) :
    merkleRoot h [a, b, c] = merkleRoot h [a, b, c, c] := by
  simp [merkleRoot, pairStep]

/-- **Validation Finding 2 (Merkle Soundness for Bounded Collision-Free Trees)**:
    For an explicit perfect binary Merkle tree of fixed depth `d` (matching `TornNote.circom`'s
    `PrivateMerkleMembership(8)`), under collision-resistance of `h`, a passing proof
    uniquely binds the leaf at the exact path index. -/
inductive PerfectTree (Hash : Type) : Nat → Type where
  | leaf : Hash → PerfectTree Hash 0
  | node {d : Nat} : PerfectTree Hash d → PerfectTree Hash d → PerfectTree Hash (d + 1)

def PerfectTree.root {Hash : Type} (h : Hash → Hash → Hash) :
    {d : Nat} → PerfectTree Hash d → Hash
  | 0, .leaf x => x
  | _ + 1, .node l r => h (l.root h) (r.root h)

def PerfectTree.leafAt {Hash : Type} :
    {d : Nat} → PerfectTree Hash d → List Side → Option Hash
  | 0, .leaf x, [] => some x
  | _ + 1, .node l _, Side.L :: path => l.leafAt path
  | _ + 1, .node _ r, Side.R :: path => r.leafAt path
  | _, _, _ => none

def PerfectTree.verifyPath {Hash : Type} [DecidableEq Hash] (h : Hash → Hash → Hash)
    (leafVal : Hash) (steps : List (ProofStep Hash)) (expectedRoot : Hash) : Bool :=
  (steps.foldr (fun step acc =>
    match step.side with
    | Side.L => h acc step.hash   -- sibling is on the right when we went Left
    | Side.R => h step.hash acc)  -- sibling is on the left when we went Right
    leafVal) == expectedRoot

/-- Collision-resistance predicate for a 2-to-1 hash compression function `h`. -/
def HashInjective {Hash : Type} (h : Hash → Hash → Hash) : Prop :=
  ∀ a₁ b₁ a₂ b₂, h a₁ b₁ = h a₂ b₂ → a₁ = a₂ ∧ b₁ = b₂

/-- Under `HashInjective h`, any bottom-up Merkle verification against `tree.root h`
    with depth-matching path proves `leafVal` is the exact leaf in `tree` at that path. -/
theorem perfectTree_verify_sound {Hash : Type} [DecidableEq Hash]
    (h : Hash → Hash → Hash) (hinj : HashInjective h)
    {d : Nat} (tree : PerfectTree Hash d) (leafVal : Hash)
    (steps : List (ProofStep Hash))
    (hlen : steps.length = d)
    (hver : (steps.foldr (fun step acc =>
      match step.side with
      | Side.L => h acc step.hash
      | Side.R => h step.hash acc) leafVal) = tree.root h) :
    tree.leafAt (steps.map ProofStep.side) = some leafVal := by
  induction tree generalizing steps with
  | leaf x =>
    cases steps with
    | nil =>
      simp only [List.foldr_nil, PerfectTree.root] at hver
      simp [PerfectTree.leafAt, hver]
    | cons _ _ => simp at hlen
  | node l r ihl ihr =>
    cases steps with
    | nil => simp at hlen
    | cons s rest =>
      simp only [List.length_cons, Nat.succ.injEq] at hlen
      simp only [List.foldr_cons, PerfectTree.root] at hver
      cases hs : s.side with
      | L =>
        simp only [hs] at hver
        obtain ⟨hl, _⟩ := hinj _ _ _ _ hver
        have hrec := ihl rest hlen hl
        simp [PerfectTree.leafAt, hs, hrec]
      | R =>
        simp only [hs] at hver
        obtain ⟨_, hr⟩ := hinj _ _ _ _ hver
        have hrec := ihr rest hlen hr
        simp [PerfectTree.leafAt, hs, hrec]

/-! ## 2b. Track 1 Hardened Padded Merkle Tree (`EMPTY_LEAF` + Strict Verifier Bounds) -/

section PaddedMerkle

/-- Exact integer ceiling `log2`: `expectedDepth 1 = 0`, `expectedDepth n = ceil(log2 n)`. -/
def expectedDepthFuel (fuel p d n : Nat) : Nat :=
  match fuel with
  | 0 => d
  | f + 1 => if p < n then expectedDepthFuel f (2 * p) (d + 1) n else d

def expectedDepth (n : Nat) : Nat :=
  if n ≤ 1 then 0 else expectedDepthFuel n 1 0 n

private theorem expectedDepthFuel_ge (fuel p d n : Nat) (hp : 1 ≤ p) (hpn : n - p ≤ fuel) :
    n ≤ p * 2 ^ (expectedDepthFuel fuel p d n - d) ∧ d ≤ expectedDepthFuel fuel p d n := by
  induction fuel generalizing p d with
  | zero =>
    simp only [expectedDepthFuel, Nat.sub_self, Nat.pow_zero, Nat.mul_one]
    omega
  | succ f ih =>
    simp only [expectedDepthFuel]
    split
    · rename_i hlt
      have hsub : n - 2 * p ≤ f := by omega
      have hrec := ih (2 * p) (d + 1) (by omega) hsub
      have hpow : expectedDepthFuel f (2 * p) (d + 1) n - d =
          (expectedDepthFuel f (2 * p) (d + 1) n - (d + 1)) + 1 := by omega
      rw [hpow, Nat.pow_succ]
      constructor
      · calc n ≤ 2 * p * 2 ^ (expectedDepthFuel f (2 * p) (d + 1) n - (d + 1)) := hrec.1
          _ = p * (2 ^ (expectedDepthFuel f (2 * p) (d + 1) n - (d + 1)) * 2) := by
            rw [Nat.mul_comm 2 p, Nat.mul_assoc, Nat.mul_comm 2 _]
      · omega
    · rename_i hge
      simp only [Nat.sub_self, Nat.pow_zero, Nat.mul_one]
      omega

theorem expectedDepth_pow2 {n : Nat} (hn : 1 ≤ n) : n ≤ 2 ^ expectedDepth n := by
  unfold expectedDepth
  split
  · have : n = 1 := by omega
    subst this; simp
  · have h := expectedDepthFuel_ge n 1 0 n (by omega) (by omega)
    simpa using h.1

/-- Pad a non-empty leaf list to `2 ^ expectedDepth leaves.length` using `emptyLeaf`. -/
def padLeaves {Hash : Type} (emptyLeaf : Hash) (leaves : List Hash) : List Hash :=
  leaves ++ List.replicate (2 ^ expectedDepth leaves.length - leaves.length) emptyLeaf

theorem padLeaves_length {Hash : Type} (emptyLeaf : Hash) (leaves : List Hash)
    (hne : 1 ≤ leaves.length) :
    (padLeaves emptyLeaf leaves).length = 2 ^ expectedDepth leaves.length := by
  have hle := expectedDepth_pow2 hne
  simp [padLeaves, List.length_append, List.length_replicate]
  omega

/-- Track 1 resolution of `odd_leaf_duplication_root_collision`:
    for `[a, b, c]`, `expectedDepth 3 = 2` (`2^2 = 4`), so `padLeaves emptyLeaf [a, b, c]`
    pads with `emptyLeaf` (`H(0x02 || "TORN-NOTE/empty-leaf/v1")`), never duplicating `c`. -/
theorem padded_three_leaves_eq {Hash : Type} (emptyLeaf a b c : Hash) :
    padLeaves emptyLeaf [a, b, c] = [a, b, c, emptyLeaf] := by
  simp [padLeaves, expectedDepth, expectedDepthFuel]

theorem padded_tail_distinct_from_dup {Hash : Type} (emptyLeaf a b c : Hash)
    (hdisj : c ≠ emptyLeaf) :
    padLeaves emptyLeaf [a, b, c] ≠ [a, b, c, c] := by
  rw [padded_three_leaves_eq]
  intro h
  injection h with _ h1
  injection h1 with _ h2
  injection h2 with _ h3
  injection h3 with hc
  exact hdisj hc.symm

/-- Strict Track 1 Merkle verifier enforcing:
    `noteCount ≥ 1`, `index < noteCount`, `proof.length = expectedDepth noteCount`,
    `index >>> proof.length = 0`, and step-side matching `index` bits. -/
def verifyMerkleSteps {Hash : Type} [BEq Hash] (h : Hash → Hash → Hash)
    (cur : Hash) (steps : List (ProofStep Hash)) (idx : Nat) : Option Hash :=
  match steps with
  | [] => some cur
  | step :: rest =>
    let expectedSide := if idx % 2 == 1 then Side.L else Side.R
    if step.side == expectedSide then
      let next := match step.side with
        | Side.L => h step.hash cur
        | Side.R => h cur step.hash
      verifyMerkleSteps h next rest (idx / 2)
    else
      none

def verifyMerkleStrict {Hash : Type} [BEq Hash] (h : Hash → Hash → Hash)
    (leafVal root : Hash) (proof : List (ProofStep Hash))
    (noteCount index : Nat) : Bool :=
  (1 ≤ noteCount) &&
  (index < noteCount) &&
  (proof.length == expectedDepth noteCount) &&
  (index >>> proof.length == 0) &&
  (verifyMerkleSteps h leafVal proof index == some root)

/-- Padding slots (`index ≥ noteCount`) are unconditionally rejected by `verifyMerkleStrict`. -/
theorem verifyMerkleStrict_rejects_padding_slot {Hash : Type} [BEq Hash]
    (h : Hash → Hash → Hash) (leafVal root : Hash) (proof : List (ProofStep Hash))
    (noteCount index : Nat) (hge : noteCount ≤ index) :
    verifyMerkleStrict h leafVal root proof noteCount index = false := by
  have hlt : ¬ (index < noteCount) := by omega
  simp [verifyMerkleStrict, hlt]

/-- Indices with nonzero bits above `proof.length` are unconditionally rejected. -/
theorem verifyMerkleStrict_rejects_high_bits {Hash : Type} [BEq Hash]
    (h : Hash → Hash → Hash) (leafVal root : Hash) (proof : List (ProofStep Hash))
    (noteCount index : Nat) (hhi : index >>> proof.length ≠ 0) :
    verifyMerkleStrict h leafVal root proof noteCount index = false := by
  simp [verifyMerkleStrict, hhi]

end PaddedMerkle

/-! ## 3. Circom `PrivateMerkleMembership` Quadratic Selector Soundness -/

section CircomSelector

/-- Models `TornNote.circom` lines 36-40 over an integral domain (e.g. prime field `F_p`,
    here abstracted via `Int` or any commutative ring without zero divisors). -/
def selectorLeft (cur sib b : Int) : Int :=
  cur + b * (sib - cur)

def selectorRight (cur sib b : Int) : Int :=
  sib + b * (cur - sib)

/-- Line 36 of `TornNote.circom`: `b * (b - 1) = 0` iff `b = 0 ∨ b = 1`. -/
theorem boolean_constraint_iff (b : Int) :
    b * (b - 1) = 0 ↔ b = 0 ∨ b = 1 := by
  constructor
  · intro h
    have hcases := Int.mul_eq_zero.mp h
    cases hcases with
    | inl hb => exact Or.inl hb
    | inr hb1 => exact Or.inr (by omega)
  · intro h
    cases h with
    | inl hb => simp [hb]
    | inr hb => simp [hb]

/-- Under `b * (b - 1) = 0`, the quadratic selector computes exact `(cur, sib)` swap. -/
theorem selector_sound (cur sib b : Int) (hbool : b * (b - 1) = 0) :
    (b = 0 ∧ selectorLeft cur sib b = cur ∧ selectorRight cur sib b = sib) ∨
    (b = 1 ∧ selectorLeft cur sib b = sib ∧ selectorRight cur sib b = cur) := by
  rcases (boolean_constraint_iff b).mp hbool with rfl | rfl
  · left
    simp [selectorLeft, selectorRight]
  · right
    refine ⟨rfl, ?_, ?_⟩ <;> simp [selectorLeft, selectorRight] <;> omega

/-- **Necessity of Line 36 (`TornNote.circom`)**:
    Without `b * (b - 1) = 0`, setting `b = 2` when `cur ≠ sib` produces a forged
    `selectorLeft` distinct from both `cur` and `sib` (matching the `path-bit=2` attack
    in `zk/circuit/test.mjs`). -/
theorem selector_malleable_without_boolean_constraint (cur sib : Int) (hne : cur ≠ sib) :
    selectorLeft cur sib 2 ≠ cur ∧ selectorLeft cur sib 2 ≠ sib := by
  simp only [selectorLeft]
  omega

end CircomSelector

end TornNoteFormal.Merkle
