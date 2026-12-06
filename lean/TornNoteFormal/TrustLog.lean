/-
  TornNoteFormal.TrustLog
  Formal mathematical validation of the 4-Tier Chain of Trust & Witnessed Append-Only
  Transparency Log (RFC 9942/9943 SCITT + C2SP tlog-witness architecture):

  1. Append-only Merkle log & consistency proof soundness (`consistency_proof_sound`):
     Under domain-separated collision-resistant hashing (0x00 leaf / 0x01 internal node),
     a verified consistency proof between `Checkpoint(n₁, r₁)` and `Checkpoint(n₂, r₂)`
     forces the `n₁` entries of tree 1 to be an exact prefix of tree 2 (`∀ i < n₁`).
  2. Witness quorum anti-equivocation (`witness_quorum_anti_equivocation`) +
     Byzantine threshold correction (`two_k_gt_n_insufficient_with_one_byzantine`):
     Proves `2 * k > n + f` (not merely `2 * k > n`) is required when up to `f` witnesses
     may be Byzantine, ensuring at least one honest witness co-signs both checkpoints.
  3. Delegation quota & revocation invariants (`delegation_quota_invariant`) +
     admission-policy necessity (`unpoliced_log_allows_over_issuance`):
     Proves total issued `noteCount` for any `delegatePk` never exceeds `maxNoteCount * maxBatches`
     when the log registration policy enforces quota & revocation at append time.
-/

namespace TornNoteFormal.TrustLog

/-! ## 1. Domain-Separated RFC 6962 / RFC 9942 / C2SP Append-Only Merkle Log -/

section MerkleLog

/-- Domain separation + collision resistance for an append-only Merkle log (`0x00` vs `0x01`). -/
structure LogCRHF {Hash : Type} (hashLeaf : List UInt8 → Hash) (hashNode : Hash → Hash → Hash) : Prop where
  leaf_inj : ∀ a b, hashLeaf a = hashLeaf b → a = b
  node_inj : ∀ l₁ r₁ l₂ r₂, hashNode l₁ r₁ = hashNode l₂ r₂ → l₁ = l₂ ∧ r₁ = r₂
  disjoint : ∀ x l r, hashLeaf x ≠ hashNode l r

private def pow2Fuel (fuel p n : Nat) : Nat :=
  match fuel with
  | 0 => p
  | f + 1 => if 2 * p < n then pow2Fuel f (2 * p) n else p

/-- Largest power of 2 strictly less than `n` (for `n ≥ 2`). -/
def largestPow2Lt (n : Nat) : Nat := pow2Fuel n 1 n

private theorem pow2Fuel_bounds (fuel p n : Nat) (hp : 1 ≤ p) (hpn : p < n)
    (hfuel : n - p ≤ fuel) :
    p ≤ pow2Fuel fuel p n ∧ pow2Fuel fuel p n < n ∧ n ≤ 2 * pow2Fuel fuel p n := by
  induction fuel generalizing p with
  | zero => omega
  | succ f ih =>
    simp only [pow2Fuel]
    split
    · rename_i h2p
      have hsub : n - 2 * p ≤ f := by omega
      have hrec := ih (2 * p) (by omega) h2p hsub
      omega
    · rename_i hge
      omega

theorem largestPow2Lt_bounds {n : Nat} (hn : 2 ≤ n) :
    1 ≤ largestPow2Lt n ∧ largestPow2Lt n < n ∧ n ≤ 2 * largestPow2Lt n := by
  exact pow2Fuel_bounds n 1 n (by omega) hn (by omega)

/-- Monotonicity / constancy on `k < n₁ < n₂`: if `k = largestPow2Lt n₂` and `k < n₁ < n₂`,
    then `largestPow2Lt n₁ = k`. -/
private theorem pow2Fuel_eq_of_between (fuel p n₁ n₂ : Nat)
    (hp : 1 ≤ p) (hpn₁ : p < n₁) (hn₁₂ : n₁ ≤ n₂) (hfuel : n₂ - p ≤ fuel)
    (hbound : n₂ ≤ 2 * pow2Fuel fuel p n₂)
    (hklt : pow2Fuel fuel p n₂ < n₁) :
    pow2Fuel fuel p n₁ = pow2Fuel fuel p n₂ := by
  induction fuel generalizing p with
  | zero => omega
  | succ f ih =>
    simp only [pow2Fuel] at hbound hklt ⊢
    by_cases h2p₂ : 2 * p < n₂
    · simp only [h2p₂, ↓reduceIte] at hbound hklt ⊢
      have h2p₁ : 2 * p < n₁ := by
        have hlo : 2 * p ≤ pow2Fuel f (2 * p) n₂ := by
          exact (pow2Fuel_bounds f (2 * p) n₂ (by omega) h2p₂ (by omega)).1
        omega
      simp only [h2p₁, ↓reduceIte]
      exact ih (2 * p) (by omega) h2p₁ (by omega) hbound hklt
    · simp only [h2p₂, ↓reduceIte] at hbound hklt ⊢
      have h2p₁ : ¬ (2 * p < n₁) := by omega
      simp [h2p₁]

theorem largestPow2Lt_between {n₁ n₂ : Nat} (h₁ : 2 ≤ n₁) (h₁₂ : n₁ ≤ n₂)
    (hklt : largestPow2Lt n₂ < n₁) :
    largestPow2Lt n₁ = largestPow2Lt n₂ := by
  have hb := largestPow2Lt_bounds (n := n₂) (by omega)
  have h1 : pow2Fuel n₂ 1 n₁ = pow2Fuel n₂ 1 n₂ :=
    pow2Fuel_eq_of_between n₂ 1 n₁ n₂ (by omega) (by omega) h₁₂ (by omega) hb.2.2 hklt
  -- `pow2Fuel m 1 n₁ = pow2Fuel n₁ 1 n₁` whenever `n₁ ≤ m`:
  have hfuel_eq : ∀ f₁ f₂ p, n₁ - p ≤ f₁ → n₁ - p ≤ f₂ → 1 ≤ p → p < n₁ →
      pow2Fuel f₁ p n₁ = pow2Fuel f₂ p n₁ := by
    intro f₁
    induction f₁ with
    | zero =>
      intro f₂ p hf₁ _ _ _
      cases f₂ with
      | zero => rfl
      | succ f₂' =>
        simp only [pow2Fuel]
        have : ¬ 2 * p < n₁ := by omega
        simp [this]
    | succ f₁' ih =>
      intro f₂ p hf₁ hf₂ hp hpn
      cases f₂ with
      | zero => omega
      | succ f₂' =>
        simp only [pow2Fuel]
        split
        · exact ih f₂' (2 * p) (by omega) (by omega) (by omega) (by assumption)
        · rfl
  rw [largestPow2Lt, hfuel_eq n₁ n₂ 1 (by omega) (by omega) (by omega) (by omega)]
  exact h1

/-- Append-only RFC 6962 / C2SP `tlog` Merkle tree hash over a list of leaf payloads. -/
def tlogRoot {Hash : Type} (hashLeaf : List UInt8 → Hash) (hashNode : Hash → Hash → Hash)
    (xs : List (List UInt8)) : Option Hash :=
  match xs with
  | [] => none
  | [x] => some (hashLeaf x)
  | a :: b :: rest =>
    let k := largestPow2Lt (a :: b :: rest).length
    match tlogRoot hashLeaf hashNode ((a :: b :: rest).take k),
          tlogRoot hashLeaf hashNode ((a :: b :: rest).drop k) with
    | some l, some r => some (hashNode l r)
    | _, _ => none
termination_by xs.length
decreasing_by
  · have hb := largestPow2Lt_bounds (n := (a :: b :: rest).length) (by simp)
    simp only [List.length_take]
    omega
  · have hb := largestPow2Lt_bounds (n := (a :: b :: rest).length) (by simp)
    simp only [List.length_drop]
    omega

theorem tlogRoot_some_iff_nonempty {Hash : Type}
    (hashLeaf : List UInt8 → Hash) (hashNode : Hash → Hash → Hash)
    (xs : List (List UInt8)) :
    (∃ r, tlogRoot hashLeaf hashNode xs = some r) ↔ xs ≠ [] := by
  constructor
  · intro ⟨r, hr⟩ hnil
    subst hnil
    simp [tlogRoot] at hr
  · intro hne
    match xs with
    | [] => contradiction
    | [x] => exact ⟨hashLeaf x, by simp [tlogRoot]⟩
    | a :: b :: rest =>
      let k := largestPow2Lt (a :: b :: rest).length
      have _hb := largestPow2Lt_bounds (n := (a :: b :: rest).length) (by simp)
      have htake_ne : (a :: b :: rest).take k ≠ [] := by
        intro h0
        have := congrArg List.length h0
        simp only [List.length_take, List.length_nil] at this
        omega
      have hdrop_ne : (a :: b :: rest).drop k ≠ [] := by
        intro h0
        have := congrArg List.length h0
        simp only [List.length_drop, List.length_nil] at this
        omega
      obtain ⟨l, hl⟩ := (tlogRoot_some_iff_nonempty hashLeaf hashNode ((a :: b :: rest).take k)).mpr htake_ne
      obtain ⟨r, hr⟩ := (tlogRoot_some_iff_nonempty hashLeaf hashNode ((a :: b :: rest).drop k)).mpr hdrop_ne
      refine ⟨hashNode l r, ?_⟩
      simp only [tlogRoot]
      rw [hl, hr]
termination_by xs.length
decreasing_by
  · have _hb := largestPow2Lt_bounds (n := (a :: b :: rest).length) (by simp)
    simp only [List.length_take]; omega
  · have _hb := largestPow2Lt_bounds (n := (a :: b :: rest).length) (by simp)
    simp only [List.length_drop]; omega

/-- Under `LogCRHF`, two equal-length logs with equal `tlogRoot` are identical entry-by-entry. -/
theorem tlogRoot_injective_same_len {Hash : Type}
    (hashLeaf : List UInt8 → Hash) (hashNode : Hash → Hash → Hash)
    (hcrhf : LogCRHF hashLeaf hashNode)
    (n : Nat) (xs ys : List (List UInt8))
    (hx : xs.length = n) (hy : ys.length = n)
    (r : Hash)
    (hrx : tlogRoot hashLeaf hashNode xs = some r)
    (hry : tlogRoot hashLeaf hashNode ys = some r) :
    xs = ys := by
  match xs, ys with
  | [], [] => rfl
  | [], _ :: _ => simp at hx hy; omega
  | _ :: _, [] => simp at hx hy; omega
  | [x], [y] =>
    simp only [tlogRoot, Option.some.injEq] at hrx hry
    have heq : hashLeaf x = hashLeaf y := hrx.trans hry.symm
    rw [hcrhf.leaf_inj x y heq]
  | [x], _ :: _ :: _ => simp at hx hy; omega
  | _ :: _ :: _, [y] => simp at hx hy; omega
  | a₁ :: b₁ :: t₁, a₂ :: b₂ :: t₂ =>
    have hn2 : 2 ≤ n := by rw [← hx]; simp
    have hb := largestPow2Lt_bounds hn2
    let k := largestPow2Lt n
    have hkx : largestPow2Lt (a₁ :: b₁ :: t₁).length = k := by rw [hx]
    have hky : largestPow2Lt (a₂ :: b₂ :: t₂).length = k := by rw [hy]
    simp only [tlogRoot, hkx, hky] at hrx hry
    cases htx : tlogRoot hashLeaf hashNode ((a₁ :: b₁ :: t₁).take k) with
    | none => simp [htx] at hrx
    | some lx =>
      cases hdx : tlogRoot hashLeaf hashNode ((a₁ :: b₁ :: t₁).drop k) with
      | none => simp [htx, hdx] at hrx
      | some rx =>
        cases hty : tlogRoot hashLeaf hashNode ((a₂ :: b₂ :: t₂).take k) with
        | none => simp [hty] at hry
        | some ly =>
          cases hdy : tlogRoot hashLeaf hashNode ((a₂ :: b₂ :: t₂).drop k) with
          | none => simp [hty, hdy] at hry
          | some ry =>
            simp only [htx, hdx, Option.some.injEq] at hrx
            simp only [hty, hdy, Option.some.injEq] at hry
            have hnode : hashNode lx rx = hashNode ly ry := hrx.trans hry.symm
            obtain ⟨hl, hr⟩ := hcrhf.node_inj _ _ _ _ hnode
            subst hl; subst hr
            have htake := tlogRoot_injective_same_len hashLeaf hashNode hcrhf k
              ((a₁ :: b₁ :: t₁).take k) ((a₂ :: b₂ :: t₂).take k)
              (by simp [hx]; omega) (by simp [hy]; omega) lx htx hty
            have hdrop := tlogRoot_injective_same_len hashLeaf hashNode hcrhf (n - k)
              ((a₁ :: b₁ :: t₁).drop k) ((a₂ :: b₂ :: t₂).drop k)
              (by simp [hx]) (by simp [hy]) rx hdx hdy
            calc a₁ :: b₁ :: t₁
                = (a₁ :: b₁ :: t₁).take k ++ (a₁ :: b₁ :: t₁).drop k := (List.take_append_drop k _).symm
              _ = (a₂ :: b₂ :: t₂).take k ++ (a₂ :: b₂ :: t₂).drop k := by rw [htake, hdrop]
              _ = a₂ :: b₂ :: t₂ := List.take_append_drop k _
termination_by n
decreasing_by
  · exact hb.2.1
  · omega

/-- Clean consistency proof carrying explicit intermediate subtree roots at each split. -/
inductive CProof (Hash : Type) where
  | zero : CProof Hash
  | eq : CProof Hash
  | left (leftHash rightHash : Hash) (sub : CProof Hash) : CProof Hash
  | right (leftHash rightHash₁ rightHash₂ : Hash) (sub : CProof Hash) : CProof Hash

def verifyCProof {Hash : Type} [DecidableEq Hash] (hashNode : Hash → Hash → Hash)
    (n₁ : Nat) (r₁ : Hash) (n₂ : Nat) (r₂ : Hash) : CProof Hash → Bool
  | .zero => n₁ == 0
  | .eq => (n₁ == n₂) && (r₁ == r₂)
  | .left leftHash rightHash sub =>
    let k := largestPow2Lt n₂
    (0 < n₁) && (n₁ < n₂) && (n₁ ≤ k) &&
    (hashNode leftHash rightHash == r₂) &&
    verifyCProof hashNode n₁ r₁ k leftHash sub
  | .right leftHash rightHash₁ rightHash₂ sub =>
    let k := largestPow2Lt n₂
    (0 < n₁) && (n₁ < n₂) && (k < n₁) &&
    (hashNode leftHash rightHash₁ == r₁) &&
    (hashNode leftHash rightHash₂ == r₂) &&
    verifyCProof hashNode (n₁ - k) rightHash₁ (n₂ - k) rightHash₂ sub

private theorem isPrefix_take {α : Type} (k : Nat) (ys : List α) : ys.take k <+: ys :=
  ⟨ys.drop k, List.take_append_drop k ys⟩

/-- **Theorem 1 (`consistency_proof_sound`)**:
    Under `LogCRHF`, if `verifyCProof` succeeds between `Checkpoint(n₁, r₁)` and
    `Checkpoint(n₂, r₂)`, then the `n₁` entries committed by `r₁` are an exact prefix
    of the `n₂` entries committed by `r₂` (`xs <+: ys`, i.e., `∀ i < n₁, xs[i]? = ys[i]?`). -/
theorem consistency_proof_sound {Hash : Type} [DecidableEq Hash]
    (hashLeaf : List UInt8 → Hash) (hashNode : Hash → Hash → Hash)
    (hcrhf : LogCRHF hashLeaf hashNode)
    (proof : CProof Hash)
    (n₁ n₂ : Nat) (r₁ r₂ : Hash)
    (xs ys : List (List UInt8))
    (hx : xs.length = n₁) (hy : ys.length = n₂)
    (hrx : tlogRoot hashLeaf hashNode xs = some r₁)
    (hry : tlogRoot hashLeaf hashNode ys = some r₂)
    (hver : verifyCProof hashNode n₁ r₁ n₂ r₂ proof = true) :
    xs <+: ys := by
  induction proof generalizing n₁ n₂ r₁ r₂ xs ys with
  | zero =>
    simp only [verifyCProof, beq_iff_eq] at hver
    subst hver
    have : xs = [] := List.length_eq_zero_iff.mp hx
    subst this
    exact List.nil_prefix
  | eq =>
    simp only [verifyCProof, Bool.and_eq_true, beq_iff_eq] at hver
    obtain ⟨hn, hr⟩ := hver
    subst hn; subst hr
    have heq := tlogRoot_injective_same_len hashLeaf hashNode hcrhf n₁ xs ys hx hy r₁ hrx hry
    subst heq
    exact List.prefix_rfl
  | left leftHash rightHash sub ih =>
    simp only [verifyCProof, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hver
    obtain ⟨⟨⟨⟨hn1_pos, hn12⟩, hn1k⟩, hnode⟩, hsub⟩ := hver
    let k := largestPow2Lt n₂
    have hn2 : 2 ≤ n₂ := by omega
    have hkb := largestPow2Lt_bounds hn2
    match ys with
    | [] => simp at hy; omega
    | [_] => simp at hy; omega
    | a :: b :: rest =>
      have hky : largestPow2Lt (a :: b :: rest).length = k := by rw [hy]
      simp only [tlogRoot, hky] at hry
      cases hty : tlogRoot hashLeaf hashNode ((a :: b :: rest).take k) with
      | none => simp [hty] at hry
      | some ly =>
        cases hdy : tlogRoot hashLeaf hashNode ((a :: b :: rest).drop k) with
        | none => simp [hty, hdy] at hry
        | some ry =>
          simp only [hty, hdy, Option.some.injEq] at hry
          have hnode_eq : hashNode leftHash rightHash = hashNode ly ry := hnode.trans hry.symm
          obtain ⟨hl, _⟩ := hcrhf.node_inj _ _ _ _ hnode_eq
          subst hl
          have htake_len : ((a :: b :: rest).take k).length = k := by
            simp only [List.length_take]; rw [hy]; omega
          have hpref := ih n₁ k r₁ leftHash xs ((a :: b :: rest).take k) hx htake_len hrx hty hsub
          exact hpref.trans (isPrefix_take k (a :: b :: rest))
  | right leftHash rightHash₁ rightHash₂ sub ih =>
    simp only [verifyCProof, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hver
    obtain ⟨⟨⟨⟨⟨hn1_pos, hn12⟩, hklt⟩, hnode₁⟩, hnode₂⟩, hsub⟩ := hver
    let k := largestPow2Lt n₂
    have hn2 : 2 ≤ n₂ := by omega
    have hkb := largestPow2Lt_bounds hn2
    have hn1_ge2 : 2 ≤ n₁ := by omega
    have hkeq : largestPow2Lt n₁ = k := largestPow2Lt_between hn1_ge2 (by omega) hklt
    match xs, ys with
    | [], _ => simp at hx; omega
    | [_], _ => simp at hx; omega
    | _, [] => simp at hy; omega
    | _, [_] => simp at hy; omega
    | a₁ :: b₁ :: rest₁, a₂ :: b₂ :: rest₂ =>
      have hkx : largestPow2Lt (a₁ :: b₁ :: rest₁).length = k := by rw [hx, hkeq]
      have hky : largestPow2Lt (a₂ :: b₂ :: rest₂).length = k := by rw [hy]
      simp only [tlogRoot, hkx] at hrx
      simp only [tlogRoot, hky] at hry
      cases htx : tlogRoot hashLeaf hashNode ((a₁ :: b₁ :: rest₁).take k) with
      | none => simp [htx] at hrx
      | some lx =>
        cases hdx : tlogRoot hashLeaf hashNode ((a₁ :: b₁ :: rest₁).drop k) with
        | none => simp [htx, hdx] at hrx
        | some rx =>
          cases hty : tlogRoot hashLeaf hashNode ((a₂ :: b₂ :: rest₂).take k) with
          | none => simp [hty] at hry
          | some ly =>
            cases hdy : tlogRoot hashLeaf hashNode ((a₂ :: b₂ :: rest₂).drop k) with
            | none => simp [hty, hdy] at hry
            | some ry =>
              simp only [htx, hdx, Option.some.injEq] at hrx
              simp only [hty, hdy, Option.some.injEq] at hry
              obtain ⟨hlx, hrx'⟩ := hcrhf.node_inj _ _ _ _ (hnode₁.trans hrx.symm)
              obtain ⟨hly, hry'⟩ := hcrhf.node_inj _ _ _ _ (hnode₂.trans hry.symm)
              subst hlx; subst hrx'; subst hly; subst hry'
              have htake₁ : ((a₁ :: b₁ :: rest₁).take k).length = k := by
                simp only [List.length_take]; rw [hx]; omega
              have htake₂ : ((a₂ :: b₂ :: rest₂).take k).length = k := by
                simp only [List.length_take]; rw [hy]; omega
              have htake_eq := tlogRoot_injective_same_len hashLeaf hashNode hcrhf k
                ((a₁ :: b₁ :: rest₁).take k) ((a₂ :: b₂ :: rest₂).take k)
                htake₁ htake₂ leftHash htx hty
              have hdrop₁ : ((a₁ :: b₁ :: rest₁).drop k).length = n₁ - k := by
                simp only [List.length_drop]; rw [hx]
              have hdrop₂ : ((a₂ :: b₂ :: rest₂).drop k).length = n₂ - k := by
                simp only [List.length_drop]; rw [hy]
              have hdrop_pref := ih (n₁ - k) (n₂ - k) rightHash₁ rightHash₂
                ((a₁ :: b₁ :: rest₁).drop k) ((a₂ :: b₂ :: rest₂).drop k)
                hdrop₁ hdrop₂ hdx hdy hsub
              obtain ⟨tail, htail⟩ := hdrop_pref
              refine ⟨tail, ?_⟩
              calc (a₁ :: b₁ :: rest₁) ++ tail
                  = ((a₁ :: b₁ :: rest₁).take k ++ (a₁ :: b₁ :: rest₁).drop k) ++ tail := by
                      rw [List.take_append_drop]
                _ = (a₁ :: b₁ :: rest₁).take k ++ ((a₁ :: b₁ :: rest₁).drop k ++ tail) := by
                      rw [List.append_assoc]
                _ = (a₂ :: b₂ :: rest₂).take k ++ (a₂ :: b₂ :: rest₂).drop k := by
                      rw [htake_eq, ← htail]
                _ = a₂ :: b₂ :: rest₂ := List.take_append_drop k _

end MerkleLog

/-! ## 2. Witness Quorum Anti-Equivocation (`2k > n + f`) -/

section WitnessQuorum

private theorem nodup_filter {α : Type} (p : α → Bool) {l : List α} (hl : l.Nodup) :
    (l.filter p).Nodup := by
  induction l with
  | nil => exact List.nodup_nil
  | cons x xs ih =>
    simp only [List.nodup_cons] at hl
    simp only [List.filter_cons]
    cases hp : p x
    · simp; exact ih hl.2
    · simp only [↓reduceIte, List.nodup_cons]
      refine ⟨fun hmem => hl.1 (List.mem_filter.mp hmem).1, ih hl.2⟩

private theorem nodup_subset_length_le {α : Type} [DecidableEq α] {a b : List α}
    (ha : a.Nodup) (hsub : ∀ x ∈ a, x ∈ b) : a.length ≤ b.length := by
  induction a generalizing b with
  | nil => simp
  | cons x xs ih =>
    simp only [List.nodup_cons] at ha
    have hx : x ∈ b := hsub x (by simp)
    have hrec : xs.length ≤ (b.erase x).length := by
      apply ih ha.2
      intro y hy
      have hyb : y ∈ b := hsub y (by simp [hy])
      have hne : y ≠ x := fun h => ha.1 (h ▸ hy)
      exact List.mem_erase_of_ne hne |>.mpr hyb
    have hpos : 0 < b.length := List.length_pos_of_mem hx
    rw [List.length_erase_of_mem hx] at hrec
    simp only [List.length_cons]
    omega

/-- Counting lemma for finite lists: if `Q₁, Q₂ ⊆ W` are `Nodup` and `Q₁.length + Q₂.length > W.length + f`,
    and `B ⊆ W` has `B.length ≤ f`, then `∃ w ∈ Q₁, w ∈ Q₂ ∧ w ∉ B`. -/
theorem quorum_honest_intersection {Witness : Type} [DecidableEq Witness]
    (W B Q₁ Q₂ : List Witness)
    (hQ₁_nd : Q₁.Nodup) (hQ₂_nd : Q₂.Nodup)
    (hQ₁_sub : ∀ w ∈ Q₁, w ∈ W) (hQ₂_sub : ∀ w ∈ Q₂, w ∈ W)
    (hB_len : B.length ≤ f)
    (hQuorum : Q₁.length + Q₂.length > W.length + f) :
    ∃ w, w ∈ Q₁ ∧ w ∈ Q₂ ∧ w ∉ B := by
  by_cases hex : ∃ w, w ∈ Q₁ ∧ w ∈ Q₂ ∧ w ∉ B
  · exact hex
  · exfalso
    -- Every `w ∈ Q₁` either is not in `Q₂`, or is in `B`.
    -- Specifically, `Q₁` and `(Q₂.filter (· ∉ B))` are disjoint subsets of `W`!
    let Q₂H := Q₂.filter (fun w => !B.contains w)
    have hQ₂H_nd : Q₂H.Nodup := nodup_filter _ hQ₂_nd
    have hDisj : ∀ w ∈ Q₁, w ∉ Q₂H := by
      intro w hw₁ hw₂
      simp only [Q₂H, List.mem_filter, Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not] at hw₂
      exact hex ⟨w, hw₁, hw₂.1, hw₂.2⟩
    have hUnion_nd : (Q₁ ++ Q₂H).Nodup := by
      rw [List.nodup_append]
      exact ⟨hQ₁_nd, hQ₂H_nd, fun a ha b hb => by
        intro h; subst h; exact hDisj a ha hb⟩
    have hUnion_sub : ∀ w ∈ (Q₁ ++ Q₂H), w ∈ W := by
      intro w hw
      simp only [List.mem_append] at hw
      rcases hw with hw₁ | hw₂
      · exact hQ₁_sub w hw₁
      · simp only [Q₂H, List.mem_filter] at hw₂
        exact hQ₂_sub w hw₂.1
    have hSumLe : Q₁.length + Q₂H.length ≤ W.length := by
      simpa [List.length_append] using nodup_subset_length_le hUnion_nd hUnion_sub
    -- Also `Q₂.length ≤ Q₂H.length + B.length` because elements of `Q₂ \ Q₂H` are distinct elements of `B`.
    let Q₂B := Q₂.filter (fun w => B.contains w)
    have hQ₂B_nd : Q₂B.Nodup := nodup_filter _ hQ₂_nd
    have hQ₂B_sub : ∀ w ∈ Q₂B, w ∈ B := by
      intro w hw
      simp only [Q₂B, List.mem_filter, List.contains_eq_mem, decide_eq_true_eq] at hw
      exact hw.2
    have hQ₂B_le : Q₂B.length ≤ B.length := nodup_subset_length_le hQ₂B_nd hQ₂B_sub
    have hPart : Q₂.length = Q₂H.length + Q₂B.length := by
      have hpart : ∀ (l : List Witness) (p : Witness → Bool),
          l.length = (l.filter (fun x => !p x)).length + (l.filter p).length := by
        intro l p
        induction l with
        | nil => simp
        | cons x xs ih =>
          simp only [List.length_cons, List.filter_cons]
          cases p x <;> simp <;> omega
      exact hpart Q₂ (fun w => B.contains w)
    omega

/-- **Theorem 2 (`witness_quorum_anti_equivocation`)**:
    Suppose a log has `n = W.length` configured witnesses with at most `f` Byzantine witnesses `B`,
    and verifiers require `k`-of-`n` co-signatures where **`2 * k > n + f`**.
    If Checkpoint `(n₁, r₁)` has valid quorum `Q₁` and Checkpoint `(n₂, r₂)` has valid quorum `Q₂`,
    and every honest witness enforces linear append-only consistency (`HonestPrefixOrder`),
    then one checkpoint MUST be a strict append-only extension of the other (no split-view attack). -/
theorem witness_quorum_anti_equivocation {Witness Hash : Type} [DecidableEq Witness]
    (W B Q₁ Q₂ : List Witness) (k f : Nat)
    (hQ₁_nd : Q₁.Nodup) (hQ₂_nd : Q₂.Nodup)
    (hQ₁_sub : ∀ w ∈ Q₁, w ∈ W) (hQ₂_sub : ∀ w ∈ Q₂, w ∈ W)
    (hQ₁_len : k ≤ Q₁.length) (hQ₂_len : k ≤ Q₂.length)
    (hB_len : B.length ≤ f)
    (hThreshold : 2 * k > W.length + f)
    (Consistent : (Nat × Hash) → (Nat × Hash) → Prop)
    (honestWitnessPolicy : ∀ w ∉ B, ∀ c₁ c₂,
      w ∈ Q₁ → w ∈ Q₂ → Consistent c₁ c₂ ∨ Consistent c₂ c₁)
    (c₁ c₂ : Nat × Hash) :
    Consistent c₁ c₂ ∨ Consistent c₂ c₁ := by
  obtain ⟨w, hw₁, hw₂, hHonest⟩ :=
    quorum_honest_intersection W B Q₁ Q₂ hQ₁_nd hQ₂_nd hQ₁_sub hQ₂_sub hB_len (by omega)
  exact honestWitnessPolicy w hHonest c₁ c₂ hw₁ hw₂

/-- **Byzantine Quorum Correction Counterexample**:
    With `n = 3, k = 2` (satisfying `2 * k > n`, since `4 > 3`) and `f = 1` Byzantine witness (`w = 2`),
    two distinct quorums `Q₁ = [0, 2]` and `Q₂ = [1, 2]` each have size `2 ≥ k`, yet their ONLY
    common witness is the Byzantine witness `2`. Hence `2 * k > n` is insufficient when `f ≥ 1`;
    tolerating `f` compromised witnesses requires `2 * k > n + f`. -/
theorem two_k_gt_n_insufficient_with_one_byzantine :
    let W : List Nat := [0, 1, 2]
    let B : List Nat := [2]
    let Q₁ : List Nat := [0, 2]
    let Q₂ : List Nat := [1, 2]
    let k := 2
    2 * k > W.length ∧
    B.length = 1 ∧
    Q₁.length = k ∧
    Q₂.length = k ∧
    ¬ (∃ w, w ∈ Q₁ ∧ w ∈ Q₂ ∧ w ∉ B) := by
  decide

end WitnessQuorum

/-! ## 3. Tier-0/1/2 Delegation Quota & Revocation Invariants -/

section DelegationQuota

structure DelegationCert where
  delegateId : String
  maxNoteCount : Nat
  maxBatches : Nat
  revocationEpoch : Nat
  deriving DecidableEq, Repr

structure BatchRecord where
  delegateId : String
  batchId : String
  noteCount : Nat
  deriving DecidableEq, Repr

inductive TrustLogEvent where
  | delegate (cert : DelegationCert)
  | batch (b : BatchRecord)
  | revoke (delegateId : String) (epoch : Nat)
  deriving DecidableEq, Repr

def issuedBatchCount (log : List TrustLogEvent) (dId : String) : Nat :=
  log.foldl (fun acc ev =>
    match ev with
    | .batch b => if b.delegateId == dId then acc + 1 else acc
    | _ => acc) 0

def issuedNoteCount (log : List TrustLogEvent) (dId : String) : Nat :=
  log.foldl (fun acc ev =>
    match ev with
    | .batch b => if b.delegateId == dId then acc + b.noteCount else acc
    | _ => acc) 0

def isRevoked (log : List TrustLogEvent) (dId : String) (certEpoch : Nat) : Bool :=
  log.any (fun ev =>
    match ev with
    | .revoke id ep => (id == dId) && (certEpoch ≤ ep)
    | _ => false)

def hasActiveCert (log : List TrustLogEvent) (cert : DelegationCert) : Bool :=
  log.any (fun ev => ev == .delegate cert) && !isRevoked log cert.delegateId cert.revocationEpoch

/-- RFC 9943 Registration Policy: a `batch` event is admitted to the witnessed log
    only if there is an active (unrevoked) `DelegationCert` for `b.delegateId` and
    both per-batch `noteCount ≤ cert.maxNoteCount` and cumulative `batchCount < cert.maxBatches`. -/
inductive PolicyAdmittedLog : List TrustLogEvent → Prop where
  | nil : PolicyAdmittedLog []
  | delegate {log : List TrustLogEvent} (cert : DelegationCert)
      (hPrev : PolicyAdmittedLog log) :
      PolicyAdmittedLog (log ++ [.delegate cert])
  | revoke {log : List TrustLogEvent} (dId : String) (epoch : Nat)
      (hPrev : PolicyAdmittedLog log) :
      PolicyAdmittedLog (log ++ [.revoke dId epoch])
  | batch {log : List TrustLogEvent} (b : BatchRecord) (cert : DelegationCert)
      (hPrev : PolicyAdmittedLog log)
      (hId : b.delegateId = cert.delegateId)
      (hActive : hasActiveCert log cert = true)
      (hNoteBound : b.noteCount ≤ cert.maxNoteCount)
      (hBatchBound : issuedBatchCount log cert.delegateId < cert.maxBatches) :
      PolicyAdmittedLog (log ++ [.batch b])

private theorem foldl_add_shift {α : Type} (f : α → Nat) (xs : List α) (init : Nat) :
    xs.foldl (fun acc x => acc + f x) init = init + xs.foldl (fun acc x => acc + f x) 0 := by
  induction xs generalizing init with
  | nil => simp
  | cons x xs ih =>
    simp only [List.foldl_cons, Nat.zero_add]
    rw [ih (init + f x), ih (f x), Nat.add_assoc]

private theorem issuedNoteCount_append (xs ys : List TrustLogEvent) (dId : String) :
    issuedNoteCount (xs ++ ys) dId = issuedNoteCount xs dId + issuedNoteCount ys dId := by
  simp only [issuedNoteCount, List.foldl_append]
  have h : ∀ (l : List TrustLogEvent) (init : Nat),
      l.foldl (fun acc ev => match ev with
        | .batch b => if b.delegateId == dId then acc + b.noteCount else acc
        | _ => acc) init =
      init + l.foldl (fun acc ev => match ev with
        | .batch b => if b.delegateId == dId then acc + b.noteCount else acc
        | _ => acc) 0 := by
    intro l init
    have hstep : (fun (acc : Nat) (ev : TrustLogEvent) =>
        match ev with
        | .batch b => if b.delegateId == dId then acc + b.noteCount else acc
        | _ => acc) =
      (fun (acc : Nat) (ev : TrustLogEvent) =>
        acc + match ev with
          | .batch b => if b.delegateId == dId then b.noteCount else 0
          | _ => 0) := by
      funext acc ev
      cases ev with
      | delegate _ => simp
      | revoke _ _ => simp
      | batch b => by_cases h : (b.delegateId == dId) = true <;> simp [h]
    rw [hstep]
    exact foldl_add_shift _ l init
  exact h ys _

private theorem issuedBatchCount_append (xs ys : List TrustLogEvent) (dId : String) :
    issuedBatchCount (xs ++ ys) dId = issuedBatchCount xs dId + issuedBatchCount ys dId := by
  simp only [issuedBatchCount, List.foldl_append]
  have h : ∀ (l : List TrustLogEvent) (init : Nat),
      l.foldl (fun acc ev => match ev with
        | .batch b => if b.delegateId == dId then acc + 1 else acc
        | _ => acc) init =
      init + l.foldl (fun acc ev => match ev with
        | .batch b => if b.delegateId == dId then acc + 1 else acc
        | _ => acc) 0 := by
    intro l init
    have hstep : (fun (acc : Nat) (ev : TrustLogEvent) =>
        match ev with
        | .batch b => if b.delegateId == dId then acc + 1 else acc
        | _ => acc) =
      (fun (acc : Nat) (ev : TrustLogEvent) =>
        acc + match ev with
          | .batch b => if b.delegateId == dId then 1 else 0
          | _ => 0) := by
      funext acc ev
      cases ev with
      | delegate _ => simp
      | revoke _ _ => simp
      | batch b => by_cases h : (b.delegateId == dId) = true <;> simp [h]
    rw [hstep]
    exact foldl_add_shift _ l init
  exact h ys _

/-- Stronger inductive invariant: in any `PolicyAdmittedLog`, for a fixed cap `(M, B)`
    such that every admitted certificate for `dId` satisfies `cert.maxNoteCount ≤ M`
    and `cert.maxBatches ≤ B`, we have `issuedNoteCount ≤ issuedBatchCount * M` and
    `issuedBatchCount ≤ B`. -/
theorem delegation_quota_invariant
    (dId : String) (capNotes capBatches : Nat)
    (log : List TrustLogEvent)
    (hLog : PolicyAdmittedLog log)
    (hCertCaps : ∀ cert, .delegate cert ∈ log → cert.delegateId = dId →
      cert.maxNoteCount ≤ capNotes ∧ cert.maxBatches ≤ capBatches) :
    issuedBatchCount log dId ≤ capBatches ∧
    issuedNoteCount log dId ≤ issuedBatchCount log dId * capNotes ∧
    issuedNoteCount log dId ≤ capBatches * capNotes := by
  induction hLog with
  | nil =>
    simp [issuedBatchCount, issuedNoteCount]
  | @delegate log cert hPrev ih =>
    have hCaps' : ∀ c, .delegate c ∈ log → c.delegateId = dId →
        c.maxNoteCount ≤ capNotes ∧ c.maxBatches ≤ capBatches :=
      fun c hc hid => hCertCaps c (List.mem_append_left _ hc) hid
    obtain ⟨hb, hn, htot⟩ := ih hCaps'
    have hB0 : issuedBatchCount [.delegate cert] dId = 0 := rfl
    have hN0 : issuedNoteCount [.delegate cert] dId = 0 := rfl
    rw [issuedBatchCount_append, issuedNoteCount_append, hB0, hN0]
    exact ⟨by omega, by omega, by omega⟩
  | @revoke log id ep hPrev ih =>
    have hCaps' : ∀ c, .delegate c ∈ log → c.delegateId = dId →
        c.maxNoteCount ≤ capNotes ∧ c.maxBatches ≤ capBatches :=
      fun c hc hid => hCertCaps c (List.mem_append_left _ hc) hid
    obtain ⟨hb, hn, htot⟩ := ih hCaps'
    have hB0 : issuedBatchCount [.revoke id ep] dId = 0 := rfl
    have hN0 : issuedNoteCount [.revoke id ep] dId = 0 := rfl
    rw [issuedBatchCount_append, issuedNoteCount_append, hB0, hN0]
    exact ⟨by omega, by omega, by omega⟩
  | @batch log b cert hPrev hId hActive hNoteBound hBatchBound ih =>
    have hCaps' : ∀ c, .delegate c ∈ log → c.delegateId = dId →
        c.maxNoteCount ≤ capNotes ∧ c.maxBatches ≤ capBatches :=
      fun c hc hid => hCertCaps c (List.mem_append_left _ hc) hid
    obtain ⟨hb, hn, _⟩ := ih hCaps'
    rw [issuedBatchCount_append, issuedNoteCount_append]
    by_cases heq : b.delegateId = dId
    · have hCertMem : .delegate cert ∈ log := by
        simp only [hasActiveCert, Bool.and_eq_true, List.any_eq_true, beq_iff_eq] at hActive
        rcases hActive.1 with ⟨ev, hev, rfl⟩
        exact hev
      have hcid : cert.delegateId = dId := hId.symm.trans heq
      obtain ⟨hMaxN, hMaxB⟩ := hCertCaps cert (List.mem_append_left _ hCertMem) hcid
      have h1 : issuedBatchCount [.batch b] dId = 1 := by simp [issuedBatchCount, beq_iff_eq, heq]
      have h2 : issuedNoteCount [.batch b] dId = b.noteCount := by simp [issuedNoteCount, beq_iff_eq, heq]
      rw [h1, h2]
      have hB1 : issuedBatchCount log dId + 1 ≤ capBatches := by
        rw [← hcid]
        omega
      have hN1 : issuedNoteCount log dId + b.noteCount ≤ (issuedBatchCount log dId + 1) * capNotes := by
        rw [Nat.add_mul, Nat.one_mul]
        omega
      have hTot : issuedNoteCount log dId + b.noteCount ≤ capBatches * capNotes :=
        Nat.le_trans hN1 (Nat.mul_le_mul_right capNotes hB1)
      exact ⟨hB1, hN1, hTot⟩
    · have h1 : issuedBatchCount [.batch b] dId = 0 := by simp [issuedBatchCount, beq_iff_eq, heq]
      have h2 : issuedNoteCount [.batch b] dId = 0 := by simp [issuedNoteCount, beq_iff_eq, heq]
      rw [h1, h2]
      simp only [Nat.add_zero]
      exact ⟨hb, hn, Nat.le_trans hn (Nat.mul_le_mul_right capNotes hb)⟩

/-- **Admission-Policy Necessity Counterexample**:
    If the Trust Log only checks signatures and append-only Merkle ordering (without enforcing
    quota at registration time), a compromised `delegatePk` with `maxNoteCount = 10, maxBatches = 1`
    can append two valid-looking batches and exceed the total `10` note bound (`20 > 10`).
    Therefore, quota enforcement MUST live in the log registration policy (RFC 9943 §3) or in
    verifier-checked cumulative log prefixes, not merely in single-batch inclusion receipts. -/
theorem unpoliced_log_allows_over_issuance :
    let cert : DelegationCert :=
      { delegateId := "bank-1", maxNoteCount := 10, maxBatches := 1, revocationEpoch := 0 }
    let b1 : BatchRecord := { delegateId := "bank-1", batchId := "b1", noteCount := 10 }
    let b2 : BatchRecord := { delegateId := "bank-1", batchId := "b2", noteCount := 10 }
    let rawLog : List TrustLogEvent := [.delegate cert, .batch b1, .batch b2]
    issuedNoteCount rawLog "bank-1" > cert.maxNoteCount * cert.maxBatches := by
  decide

end DelegationQuota

end TornNoteFormal.TrustLog
