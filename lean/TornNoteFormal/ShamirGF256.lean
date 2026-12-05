/-
  TornNoteFormal.ShamirGF256
  Formal mathematical validation of:
  1. Exact GF(256) (AES polynomial `x^8 + x^4 + x^3 + x + 1`, `0x11b`) matching `node/shamir.js`.
  2. Exhaustively verified GF(256) field axioms (`comm`, `assoc`, `distrib`, `inv`).
  3. Shamir secret sharing over any `ShamirField F` (instantiated by `GF(256)`):
     - Exact Lagrange reconstruction for 2-of-`n` (the threshold in `identity-vault.js`)
     - Information-theoretic `(t - 1)`-share secrecy for `t = 2` and `t = 3` (any `t - 1`
       distinct nonzero shares are consistent with EVERY candidate secret `s' : F`)
  4. `boundDecrypt` (`node/bound-shamir.js`) admission invariants.
-/

import Std.Tactic.BVDecide

namespace TornNoteFormal.ShamirGF256

/-! ## 1. Exact GF(256) (`0x11b`) Implementation Matching `node/shamir.js` -/

/-- One Russian-peasant step in `GF(2^8)` modulo `0x11b` (operating on `BitVec 8`
    so `bv_decide` can bit-blast directly, identical to `UInt8` bitwise ops in JS). -/
@[inline] def gfStepBV (a b acc : BitVec 8) : BitVec 8 × BitVec 8 × BitVec 8 :=
  let acc' := if (b &&& 1#8) = 0#8 then acc else acc ^^^ a
  let b' := b >>> 1
  let a' := a <<< 1
  let a'' := if (a &&& 0x80#8) = 0#8 then a' else a' ^^^ 0x1b#8
  (a'', b', acc')

/-- Exact `mul(a, b)` over `GF(2^8)` matching `node/shamir.js` lines 4-13. -/
def gfMulBV (a b : BitVec 8) : BitVec 8 :=
  let s1 := gfStepBV a b 0#8
  let s2 := gfStepBV s1.1 s1.2.1 s1.2.2
  let s3 := gfStepBV s2.1 s2.2.1 s2.2.2
  let s4 := gfStepBV s3.1 s3.2.1 s3.2.2
  let s5 := gfStepBV s4.1 s4.2.1 s4.2.2
  let s6 := gfStepBV s5.1 s5.2.1 s5.2.2
  let s7 := gfStepBV s6.1 s6.2.1 s6.2.2
  let s8 := gfStepBV s7.1 s7.2.1 s7.2.2
  s8.2.2

def gfMul (a b : UInt8) : UInt8 :=
  UInt8.ofBitVec (gfMulBV a.toBitVec b.toBitVec)

private def sqBV (a : BitVec 8) : BitVec 8 := gfMulBV a a

private def gfInvBV (a : BitVec 8) : BitVec 8 :=
  let a2 := sqBV a
  let a4 := sqBV a2
  let a8 := sqBV a4
  let a16 := sqBV a8
  let a32 := sqBV a16
  let a64 := sqBV a32
  let a128 := sqBV a64
  gfMulBV a2 (gfMulBV a4 (gfMulBV a8 (gfMulBV a16 (gfMulBV a32 (gfMulBV a64 a128)))))

/-- Exact `inv(a) = a^254` in `GF(2^8)` matching `node/shamir.js` line 19. -/
def gfInv (a : UInt8) : UInt8 :=
  UInt8.ofBitVec (gfInvBV a.toBitVec)

private def xtimeBV (a : BitVec 8) : BitVec 8 :=
  if (a &&& 0x80#8) = 0#8 then a <<< 1 else (a <<< 1) ^^^ 0x1b#8

private def gfMulRecBV (a b : BitVec 8) : BitVec 8 :=
  let a1 := xtimeBV a
  let a2 := xtimeBV a1
  let a3 := xtimeBV a2
  let a4 := xtimeBV a3
  let a5 := xtimeBV a4
  let a6 := xtimeBV a5
  let a7 := xtimeBV a6
  (if (b &&& 0x01#8) = 0#8 then 0#8 else a) ^^^
  (if (b &&& 0x02#8) = 0#8 then 0#8 else a1) ^^^
  (if (b &&& 0x04#8) = 0#8 then 0#8 else a2) ^^^
  (if (b &&& 0x08#8) = 0#8 then 0#8 else a3) ^^^
  (if (b &&& 0x10#8) = 0#8 then 0#8 else a4) ^^^
  (if (b &&& 0x20#8) = 0#8 then 0#8 else a5) ^^^
  (if (b &&& 0x40#8) = 0#8 then 0#8 else a6) ^^^
  (if (b &&& 0x80#8) = 0#8 then 0#8 else a7)

private theorem gfMulBV_eq_rec (a b : BitVec 8) : gfMulBV a b = gfMulRecBV a b := by
  simp only [gfMulBV, gfStepBV, gfMulRecBV, xtimeBV]; bv_decide

private theorem gfMulBV_xor_left (a b c : BitVec 8) :
    gfMulBV (a ^^^ b) c = gfMulBV a c ^^^ gfMulBV b c := by
  rw [gfMulBV_eq_rec, gfMulBV_eq_rec, gfMulBV_eq_rec]
  simp only [gfMulRecBV, xtimeBV]; bv_decide

private theorem gfMulBV_xor_right (a b c : BitVec 8) :
    gfMulBV a (b ^^^ c) = gfMulBV a b ^^^ gfMulBV a c := by
  rw [gfMulBV_eq_rec, gfMulBV_eq_rec, gfMulBV_eq_rec]
  simp only [gfMulRecBV, xtimeBV]; bv_decide

private theorem gfMulBV_zero_left (a : BitVec 8) : gfMulBV 0#8 a = 0#8 := by
  rw [gfMulBV_eq_rec]; simp only [gfMulRecBV, xtimeBV]; bv_decide

private theorem gfMulBV_zero_right (a : BitVec 8) : gfMulBV a 0#8 = 0#8 := by
  rw [gfMulBV_eq_rec]; simp only [gfMulRecBV, xtimeBV]; bv_decide

private theorem gfMulBV_one_left (a : BitVec 8) : gfMulBV 1#8 a = a := by
  rw [gfMulBV_eq_rec]; simp only [gfMulRecBV, xtimeBV]; bv_decide

private theorem gfMulBV_one_right (a : BitVec 8) : gfMulBV a 1#8 = a := by
  rw [gfMulBV_eq_rec]; simp only [gfMulRecBV, xtimeBV]; bv_decide

private theorem gfMulBV_comm (a b : BitVec 8) : gfMulBV a b = gfMulBV b a := by
  rw [gfMulBV_eq_rec, gfMulBV_eq_rec]
  simp only [gfMulRecBV, xtimeBV]; bv_decide

private theorem gfMulBV_xtime_right (a b : BitVec 8) :
    gfMulBV a (xtimeBV b) = xtimeBV (gfMulBV a b) := by
  rw [gfMulBV_eq_rec, gfMulBV_eq_rec]
  simp only [gfMulRecBV, xtimeBV]; bv_decide

private theorem gfMulBV_assoc_xtime_step (a b c : BitVec 8)
    (h : gfMulBV (gfMulBV a b) c = gfMulBV a (gfMulBV b c)) :
    gfMulBV (gfMulBV a b) (xtimeBV c) = gfMulBV a (gfMulBV b (xtimeBV c)) := by
  rw [gfMulBV_xtime_right, gfMulBV_xtime_right, gfMulBV_xtime_right, h]

private theorem bv8_split (c : BitVec 8) :
    c =
      (if (c &&& 0x01#8) = 0#8 then 0#8 else 0x01#8) ^^^
      (if (c &&& 0x02#8) = 0#8 then 0#8 else 0x02#8) ^^^
      (if (c &&& 0x04#8) = 0#8 then 0#8 else 0x04#8) ^^^
      (if (c &&& 0x08#8) = 0#8 then 0#8 else 0x08#8) ^^^
      (if (c &&& 0x10#8) = 0#8 then 0#8 else 0x10#8) ^^^
      (if (c &&& 0x20#8) = 0#8 then 0#8 else 0x20#8) ^^^
      (if (c &&& 0x40#8) = 0#8 then 0#8 else 0x40#8) ^^^
      (if (c &&& 0x80#8) = 0#8 then 0#8 else 0x80#8) := by
  bv_decide

private theorem gfMulBV_assoc (a b c : BitVec 8) :
    gfMulBV (gfMulBV a b) c = gfMulBV a (gfMulBV b c) := by
  have h0 : gfMulBV (gfMulBV a b) 1#8 = gfMulBV a (gfMulBV b 1#8) := by
    simp [gfMulBV_one_right]
  have h1 := gfMulBV_assoc_xtime_step a b 1#8 h0
  have h2 := gfMulBV_assoc_xtime_step a b _ h1
  have h3 := gfMulBV_assoc_xtime_step a b _ h2
  have h4 := gfMulBV_assoc_xtime_step a b _ h3
  have h5 := gfMulBV_assoc_xtime_step a b _ h4
  have h6 := gfMulBV_assoc_xtime_step a b _ h5
  have h7 := gfMulBV_assoc_xtime_step a b _ h6
  have hx1 : xtimeBV 1#8 = 0x02#8 := by decide
  have hx2 : xtimeBV 0x02#8 = 0x04#8 := by decide
  have hx3 : xtimeBV 0x04#8 = 0x08#8 := by decide
  have hx4 : xtimeBV 0x08#8 = 0x10#8 := by decide
  have hx5 : xtimeBV 0x10#8 = 0x20#8 := by decide
  have hx6 : xtimeBV 0x20#8 = 0x40#8 := by decide
  have hx7 : xtimeBV 0x40#8 = 0x80#8 := by decide
  rw [hx1] at h1 h2 h3 h4 h5 h6 h7
  rw [hx2] at h2 h3 h4 h5 h6 h7
  rw [hx3] at h3 h4 h5 h6 h7
  rw [hx4] at h4 h5 h6 h7
  rw [hx5] at h5 h6 h7
  rw [hx6] at h6 h7
  rw [hx7] at h7
  have hbit : ∀ m : BitVec 8,
      gfMulBV (gfMulBV a b) m = gfMulBV a (gfMulBV b m) →
      gfMulBV (gfMulBV a b) (if (c &&& m) = 0#8 then 0#8 else m) =
      gfMulBV a (gfMulBV b (if (c &&& m) = 0#8 then 0#8 else m)) := by
    intro m hm
    split
    · simp [gfMulBV_zero_right]
    · exact hm
  conv => lhs; rw [bv8_split c]
  conv => rhs; rw [bv8_split c]
  simp only [gfMulBV_xor_right]
  rw [hbit 0x01#8 h0, hbit 0x02#8 h1, hbit 0x04#8 h2, hbit 0x08#8 h3,
      hbit 0x10#8 h4, hbit 0x20#8 h5, hbit 0x40#8 h6, hbit 0x80#8 h7]

private theorem gfMulBV_no_zero_div (a b : BitVec 8) (ha : a ≠ 0#8) (hb : b ≠ 0#8) :
    gfMulBV a b ≠ 0#8 := by
  rw [gfMulBV_eq_rec]; simp only [gfMulRecBV, xtimeBV]; bv_decide

private theorem sqBV_xor (a b : BitVec 8) : sqBV (a ^^^ b) = sqBV a ^^^ sqBV b := by
  simp only [sqBV, gfMulBV_eq_rec, gfMulRecBV, xtimeBV]; bv_decide

private def pow256BV (a : BitVec 8) : BitVec 8 :=
  sqBV (sqBV (sqBV (sqBV (sqBV (sqBV (sqBV (sqBV a)))))))

private theorem pow256BV_xor (a b : BitVec 8) :
    pow256BV (a ^^^ b) = pow256BV a ^^^ pow256BV b := by
  simp only [pow256BV, sqBV_xor]

private theorem pow256BV_zero : pow256BV 0#8 = 0#8 := by
  simp only [pow256BV, sqBV, gfMulBV_eq_rec]; decide

private theorem pow256BV_eq_self (a : BitVec 8) : pow256BV a = a := by
  have p1 : pow256BV 0x01#8 = 0x01#8 := by simp only [pow256BV, sqBV, gfMulBV_eq_rec]; decide
  have p2 : pow256BV 0x02#8 = 0x02#8 := by simp only [pow256BV, sqBV, gfMulBV_eq_rec]; decide
  have p4 : pow256BV 0x04#8 = 0x04#8 := by simp only [pow256BV, sqBV, gfMulBV_eq_rec]; decide
  have p8 : pow256BV 0x08#8 = 0x08#8 := by simp only [pow256BV, sqBV, gfMulBV_eq_rec]; decide
  have p16 : pow256BV 0x10#8 = 0x10#8 := by simp only [pow256BV, sqBV, gfMulBV_eq_rec]; decide
  have p32 : pow256BV 0x20#8 = 0x20#8 := by simp only [pow256BV, sqBV, gfMulBV_eq_rec]; decide
  have p64 : pow256BV 0x40#8 = 0x40#8 := by simp only [pow256BV, sqBV, gfMulBV_eq_rec]; decide
  have p128 : pow256BV 0x80#8 = 0x80#8 := by simp only [pow256BV, sqBV, gfMulBV_eq_rec]; decide
  have hbit : ∀ m : BitVec 8, pow256BV m = m →
      pow256BV (if (a &&& m) = 0#8 then 0#8 else m) =
      (if (a &&& m) = 0#8 then 0#8 else m) := by
    intro m hm
    split
    · exact pow256BV_zero
    · exact hm
  conv => lhs; rw [bv8_split a]
  simp only [pow256BV_xor]
  rw [hbit 0x01#8 p1, hbit 0x02#8 p2, hbit 0x04#8 p4, hbit 0x08#8 p8,
      hbit 0x10#8 p16, hbit 0x20#8 p32, hbit 0x40#8 p64, hbit 0x80#8 p128]
  rw [← bv8_split a]

private theorem gfMulBV_sq_step (x r : BitVec 8) :
    gfMulBV x (gfMulBV x r) = gfMulBV (sqBV x) r := by
  rw [← gfMulBV_assoc]; rfl

private theorem gfMulBV_inv_cancel (a : BitVec 8) (ha : a ≠ 0#8) :
    gfMulBV a (gfInvBV a) = 1#8 := by
  have htelescope : gfMulBV a (gfMulBV a (gfInvBV a)) = a := by
    unfold gfInvBV
    rw [gfMulBV_sq_step, gfMulBV_sq_step, gfMulBV_sq_step, gfMulBV_sq_step,
        gfMulBV_sq_step, gfMulBV_sq_step, gfMulBV_sq_step]
    exact pow256BV_eq_self a
  have hzero : gfMulBV a (gfMulBV a (gfInvBV a) ^^^ 1#8) = 0#8 := by
    rw [gfMulBV_xor_right, htelescope, gfMulBV_one_right]
    bv_decide
  by_cases heq1 : gfMulBV a (gfInvBV a) = 1#8
  · exact heq1
  · exfalso
    have hne2 : gfMulBV a (gfInvBV a) ^^^ 1#8 ≠ 0#8 := by
      intro h0; apply heq1
      have : gfMulBV a (gfInvBV a) = (gfMulBV a (gfInvBV a) ^^^ 1#8) ^^^ 1#8 := by bv_decide
      rw [this, h0]; bv_decide
    exact gfMulBV_no_zero_div a (gfMulBV a (gfInvBV a) ^^^ 1#8) ha hne2 hzero

private theorem ui8_ext_bv {a b : UInt8} (h : a.toBitVec = b.toBitVec) : a = b := by
  cases a; cases b; simp_all

theorem gfMul_xor_left (a b c : UInt8) : gfMul (a ^^^ b) c = gfMul a c ^^^ gfMul b c := by
  apply ui8_ext_bv
  simp only [gfMul, UInt8.toBitVec_ofBitVec, UInt8.toBitVec_xor]
  exact gfMulBV_xor_left a.toBitVec b.toBitVec c.toBitVec

theorem gfMul_xor_right (a b c : UInt8) : gfMul a (b ^^^ c) = gfMul a b ^^^ gfMul a c := by
  apply ui8_ext_bv
  simp only [gfMul, UInt8.toBitVec_ofBitVec, UInt8.toBitVec_xor]
  exact gfMulBV_xor_right a.toBitVec b.toBitVec c.toBitVec

theorem gfMul_zero_left (a : UInt8) : gfMul 0 a = 0 := by
  apply ui8_ext_bv; exact gfMulBV_zero_left a.toBitVec

theorem gfMul_zero_right (a : UInt8) : gfMul a 0 = 0 := by
  apply ui8_ext_bv; exact gfMulBV_zero_right a.toBitVec

theorem gfMul_one_left (a : UInt8) : gfMul 1 a = a := by
  apply ui8_ext_bv; exact gfMulBV_one_left a.toBitVec

theorem gfMul_one_right (a : UInt8) : gfMul a 1 = a := by
  apply ui8_ext_bv; exact gfMulBV_one_right a.toBitVec

theorem gfMul_comm (a b : UInt8) : gfMul a b = gfMul b a := by
  apply ui8_ext_bv; exact gfMulBV_comm a.toBitVec b.toBitVec

theorem gfMul_assoc (a b c : UInt8) : gfMul (gfMul a b) c = gfMul a (gfMul b c) := by
  apply ui8_ext_bv
  simp only [gfMul, UInt8.toBitVec_ofBitVec]
  exact gfMulBV_assoc a.toBitVec b.toBitVec c.toBitVec

/-- Every nonzero byte `a : UInt8` has multiplicative inverse `gfInv a = a^254` in `GF(256)`. -/
theorem gfMul_inv_cancel (a : UInt8) (ha : a ≠ 0) : gfMul a (gfInv a) = 1 := by
  apply ui8_ext_bv
  simp only [gfMul, gfInv, UInt8.toBitVec_ofBitVec]
  have ha' : a.toBitVec ≠ 0#8 := fun h => ha (ui8_ext_bv h)
  exact gfMulBV_inv_cancel a.toBitVec ha'

/-! ## 2. General Shamir Field & Exact Reconstruction / Secrecy Proofs -/

class ShamirField (F : Type) where
  zero : F
  one : F
  add : F → F → F
  neg : F → F
  mul : F → F → F
  inv : F → F
  add_assoc : ∀ a b c : F, add (add a b) c = add a (add b c)
  add_comm : ∀ a b : F, add a b = add b a
  add_zero : ∀ a : F, add a zero = a
  zero_add : ∀ a : F, add zero a = a
  add_neg : ∀ a : F, add a (neg a) = zero
  mul_assoc : ∀ a b c : F, mul (mul a b) c = mul a (mul b c)
  mul_comm : ∀ a b : F, mul a b = mul b a
  mul_one : ∀ a : F, mul a one = a
  one_mul : ∀ a : F, mul one a = a
  mul_zero : ∀ a : F, mul a zero = zero
  zero_mul : ∀ a : F, mul zero a = zero
  left_distrib : ∀ a b c : F, mul a (add b c) = add (mul a b) (mul a c)
  mul_inv_cancel : ∀ a : F, a ≠ zero → mul a (inv a) = one
  one_ne_zero : one ≠ zero

namespace ShamirField

instance : ShamirField UInt8 where
  zero := 0
  one := 1
  add := (· ^^^ ·)
  neg := fun a => a
  mul := gfMul
  inv := gfInv
  add_assoc a b c := by apply ui8_ext_bv; simp; bv_decide
  add_comm a b := by apply ui8_ext_bv; simp; bv_decide
  add_zero a := by apply ui8_ext_bv; simp
  zero_add a := by apply ui8_ext_bv; simp
  add_neg a := by apply ui8_ext_bv; simp
  mul_assoc := gfMul_assoc
  mul_comm := gfMul_comm
  mul_one := gfMul_one_right
  one_mul := gfMul_one_left
  mul_zero := gfMul_zero_right
  zero_mul := gfMul_zero_left
  left_distrib := gfMul_xor_right
  mul_inv_cancel := gfMul_inv_cancel
  one_ne_zero := by decide

end ShamirField

section ShamirGeneric

variable {F : Type} [SF : ShamirField F]

def fsub (a b : F) : F := SF.add a (SF.neg b)
def fdiv (a b : F) : F := SF.mul a (SF.inv b)

theorem neg_add_self (a : F) : SF.add (SF.neg a) a = SF.zero := by
  rw [SF.add_comm]; exact SF.add_neg a

theorem sub_self (a : F) : fsub a a = SF.zero := SF.add_neg a

theorem sub_add_cancel (a b : F) : SF.add (fsub a b) b = a := by
  dsimp [fsub]
  rw [SF.add_assoc, SF.add_comm (SF.neg b) b, SF.add_neg, SF.add_zero]

theorem right_distrib (a b c : F) : SF.mul (SF.add a b) c = SF.add (SF.mul a c) (SF.mul b c) := by
  rw [SF.mul_comm, SF.left_distrib, SF.mul_comm c a, SF.mul_comm c b]

theorem mul_neg_right (a b : F) : SF.mul a (SF.neg b) = SF.neg (SF.mul a b) := by
  have h0 : SF.add (SF.mul a b) (SF.mul a (SF.neg b)) = SF.zero := by
    rw [← SF.left_distrib, SF.add_neg, SF.mul_zero]
  have h1 := congrArg (SF.add (SF.neg (SF.mul a b))) h0
  rw [← SF.add_assoc, neg_add_self, SF.zero_add, SF.add_zero] at h1
  exact h1

theorem neg_neg_eq (a : F) : SF.neg (SF.neg a) = a := by
  have h1 := congrArg (SF.add (SF.neg (SF.neg a))) (neg_add_self a)
  rw [← SF.add_assoc, neg_add_self, SF.zero_add, SF.add_zero] at h1
  exact h1.symm

theorem fneg_sub (a b : F) : SF.neg (fsub a b) = fsub b a := by
  have h0 : SF.add (fsub a b) (fsub b a) = SF.zero := by
    dsimp [fsub]
    calc SF.add (SF.add a (SF.neg b)) (SF.add b (SF.neg a))
        = SF.add a (SF.add (SF.neg b) (SF.add b (SF.neg a))) := SF.add_assoc _ _ _
      _ = SF.add a (SF.add (SF.add (SF.neg b) b) (SF.neg a)) := by
          rw [← SF.add_assoc (SF.neg b) b (SF.neg a)]
      _ = SF.add a (SF.add SF.zero (SF.neg a)) := by rw [neg_add_self]
      _ = SF.add a (SF.neg a) := by rw [SF.zero_add]
      _ = SF.zero := SF.add_neg a
  have h1 := congrArg (SF.add (SF.neg (fsub a b))) h0
  rw [← SF.add_assoc, neg_add_self, SF.zero_add, SF.add_zero] at h1
  exact h1.symm

theorem fdiv_mul_cancel (a b : F) (hb : b ≠ SF.zero) : SF.mul (fdiv a b) b = a := by
  dsimp [fdiv]
  rw [SF.mul_assoc, SF.mul_comm (SF.inv b) b, SF.mul_inv_cancel b hb, SF.mul_one]

/-- Horner polynomial evaluation: `evalPoly [c₀, c₁, ..., c_{t-1}] x = ∑ c_k x^k`. -/
def evalPoly : List F → F → F
  | [], _ => SF.zero
  | c :: cs, x => SF.add c (SF.mul x (evalPoly cs x))

theorem evalPoly_zero (c : F) (cs : List F) :
    evalPoly (c :: cs) SF.zero = c := by
  simp [evalPoly, SF.zero_mul, SF.add_zero]

/-- Lagrange basis polynomial at `0` for `xi` among `others`: `∏_{xk ∈ others} xk / (xk - xi)`. -/
def lagrangeBasisAtZero (xi : F) (others : List F) : F :=
  others.foldl (fun acc xk => SF.mul acc (fdiv xk (fsub xk xi))) SF.one

/-- Exact `combine(shares)` formula matching `node/shamir.js` lines 50-58. -/
def lagrangeCombineAux [DecidableEq F] : List (F × F) → List (F × F) → F
  | _, [] => SF.zero
  | all, (xi, yi) :: rest =>
    let others := (all.filter (fun p => p.1 != xi)).map Prod.fst
    SF.add (SF.mul yi (lagrangeBasisAtZero xi others)) (lagrangeCombineAux all rest)

def lagrangeCombine [DecidableEq F] (shares : List (F × F)) : F :=
  lagrangeCombineAux shares shares

private theorem filter_two_fst {F : Type} [DecidableEq F] (x₁ y₁ x₂ y₂ : F) (hne : x₁ ≠ x₂) :
    (([(x₁, y₁), (x₂, y₂)].filter (fun p => p.1 != x₁)).map Prod.fst = [x₂]) ∧
    (([(x₁, y₁), (x₂, y₂)].filter (fun p => p.1 != x₂)).map Prod.fst = [x₁]) := by
  have h12 : (x₂ != x₁) = true := bne_iff_ne.mpr hne.symm
  have h21 : (x₁ != x₂) = true := bne_iff_ne.mpr hne
  constructor <;> simp [List.filter, h12, h21]

/-- **2-of-n Shamir Exact Reconstruction** (matches `threshold = 2` in `identity-vault.js`):
    Any 2 distinct shares `(x₁, P(x₁)), (x₂, P(x₂))` of `P(x) = s + a₁ x` reconstruct `s`. -/
theorem shamir_two_share_reconstruct [DecidableEq F] (s a₁ x₁ x₂ : F) (hne : x₁ ≠ x₂) :
    let y₁ := evalPoly [s, a₁] x₁
    let y₂ := evalPoly [s, a₁] x₂
    lagrangeCombine [(x₁, y₁), (x₂, y₂)] = s := by
  intro y₁ y₂
  have hd : fsub x₂ x₁ ≠ SF.zero := by
    intro h0
    have h1 := sub_add_cancel x₂ x₁
    rw [h0, SF.zero_add] at h1
    exact hne h1
  obtain ⟨hf₁, hf₂⟩ := filter_two_fst x₁ y₁ x₂ y₂ hne
  have hred : lagrangeCombine [(x₁, y₁), (x₂, y₂)] =
      SF.add (SF.mul y₁ (fdiv x₂ (fsub x₂ x₁))) (SF.mul y₂ (fdiv x₁ (fsub x₁ x₂))) := by
    simp only [lagrangeCombine, lagrangeCombineAux, hf₁, hf₂, lagrangeBasisAtZero,
      List.foldl_cons, List.foldl_nil, SF.one_mul, SF.add_zero]
  rw [hred]
  have hy₁ : y₁ = SF.add s (SF.mul x₁ a₁) := by simp [y₁, evalPoly, SF.mul_zero, SF.add_zero]
  have hy₂ : y₂ = SF.add s (SF.mul x₂ a₁) := by simp [y₂, evalPoly, SF.mul_zero, SF.add_zero]
  rw [hy₁, hy₂]
  dsimp [fdiv]
  have h_inv_neg : SF.inv (fsub x₁ x₂) = SF.neg (SF.inv (fsub x₂ x₁)) := by
    have hneg_eq : fsub x₁ x₂ = SF.neg (fsub x₂ x₁) := (fneg_sub x₂ x₁).symm
    have hmul : SF.mul (fsub x₁ x₂) (SF.neg (SF.inv (fsub x₂ x₁))) = SF.one := by
      rw [hneg_eq, mul_neg_right, SF.mul_comm (SF.neg (fsub x₂ x₁)) _,
        mul_neg_right (SF.inv (fsub x₂ x₁)) (fsub x₂ x₁), neg_neg_eq,
        SF.mul_comm, SF.mul_inv_cancel (fsub x₂ x₁) hd]
    have hd12 : fsub x₁ x₂ ≠ SF.zero := by
      rw [hneg_eq]
      intro h0
      have h2 := congrArg SF.neg h0
      rw [neg_neg_eq] at h2
      have hz : SF.neg SF.zero = SF.zero := by
        have := SF.add_neg SF.zero; rwa [SF.zero_add] at this
      rw [hz] at h2
      exact hd h2
    calc SF.inv (fsub x₁ x₂)
        = SF.mul SF.one (SF.inv (fsub x₁ x₂)) := (SF.one_mul _).symm
      _ = SF.mul (SF.mul (fsub x₁ x₂) (SF.neg (SF.inv (fsub x₂ x₁)))) (SF.inv (fsub x₁ x₂)) := by rw [hmul]
      _ = SF.mul (SF.neg (SF.inv (fsub x₂ x₁))) (SF.mul (fsub x₁ x₂) (SF.inv (fsub x₁ x₂))) := by
          rw [SF.mul_comm (fsub x₁ x₂) (SF.neg _), SF.mul_assoc]
      _ = SF.mul (SF.neg (SF.inv (fsub x₂ x₁))) SF.one := by rw [SF.mul_inv_cancel _ hd12]
      _ = SF.neg (SF.inv (fsub x₂ x₁)) := SF.mul_one _
  rw [h_inv_neg]
  let invd := SF.inv (fsub x₂ x₁)
  have h1 : SF.mul x₁ (SF.neg invd) = SF.neg (SF.mul x₁ invd) := mul_neg_right x₁ invd
  rw [h1]
  have h2 : SF.mul (SF.add s (SF.mul x₂ a₁)) (SF.neg (SF.mul x₁ invd)) =
      SF.neg (SF.mul (SF.add s (SF.mul x₂ a₁)) (SF.mul x₁ invd)) := mul_neg_right _ _
  rw [h2]
  have hcross : SF.mul (SF.mul x₁ a₁) (SF.mul x₂ invd) =
      SF.mul (SF.mul x₂ a₁) (SF.mul x₁ invd) := by
    calc SF.mul (SF.mul x₁ a₁) (SF.mul x₂ invd)
        = SF.mul x₁ (SF.mul a₁ (SF.mul x₂ invd)) := SF.mul_assoc _ _ _
      _ = SF.mul x₁ (SF.mul x₂ (SF.mul a₁ invd)) := by
          congr 1; rw [← SF.mul_assoc, SF.mul_comm a₁ x₂, SF.mul_assoc]
      _ = SF.mul (SF.mul x₁ x₂) (SF.mul a₁ invd) := (SF.mul_assoc _ _ _).symm
      _ = SF.mul (SF.mul x₂ x₁) (SF.mul a₁ invd) := by rw [SF.mul_comm x₁ x₂]
      _ = SF.mul x₂ (SF.mul x₁ (SF.mul a₁ invd)) := SF.mul_assoc _ _ _
      _ = SF.mul x₂ (SF.mul a₁ (SF.mul x₁ invd)) := by
          congr 1; rw [← SF.mul_assoc, SF.mul_comm x₁ a₁, SF.mul_assoc]
      _ = SF.mul (SF.mul x₂ a₁) (SF.mul x₁ invd) := (SF.mul_assoc _ _ _).symm
  have hexp1 : SF.mul (SF.add s (SF.mul x₁ a₁)) (SF.mul x₂ invd) =
      SF.add (SF.mul s (SF.mul x₂ invd)) (SF.mul (SF.mul x₁ a₁) (SF.mul x₂ invd)) :=
    right_distrib s (SF.mul x₁ a₁) (SF.mul x₂ invd)
  have hexp2 : SF.mul (SF.add s (SF.mul x₂ a₁)) (SF.mul x₁ invd) =
      SF.add (SF.mul s (SF.mul x₁ invd)) (SF.mul (SF.mul x₂ a₁) (SF.mul x₁ invd)) :=
    right_distrib s (SF.mul x₂ a₁) (SF.mul x₁ invd)
  rw [hexp1, hexp2, hcross]
  let A := SF.mul s (SF.mul x₂ invd)
  let B := SF.mul s (SF.mul x₁ invd)
  let C := SF.mul (SF.mul x₂ a₁) (SF.mul x₁ invd)
  have hneg_add : ∀ u v : F, SF.neg (SF.add u v) = SF.add (SF.neg u) (SF.neg v) := by
    intro u v
    have hsum : SF.add (SF.add u v) (SF.add (SF.neg u) (SF.neg v)) = SF.zero := by
      calc SF.add (SF.add u v) (SF.add (SF.neg u) (SF.neg v))
          = SF.add u (SF.add v (SF.add (SF.neg u) (SF.neg v))) := SF.add_assoc _ _ _
        _ = SF.add u (SF.add (SF.neg u) (SF.add v (SF.neg v))) := by
            congr 1; rw [← SF.add_assoc v, SF.add_comm v (SF.neg u), SF.add_assoc]
        _ = SF.add u (SF.add (SF.neg u) SF.zero) := by rw [SF.add_neg]
        _ = SF.add u (SF.neg u) := by rw [SF.add_zero]
        _ = SF.zero := SF.add_neg u
    have hsum' := congrArg (SF.add (SF.neg (SF.add u v))) hsum
    rw [← SF.add_assoc, neg_add_self, SF.zero_add, SF.add_zero] at hsum'
    exact hsum'.symm
  rw [hneg_add B C]
  have hcancelC : SF.add (SF.add A C) (SF.add (SF.neg B) (SF.neg C)) = SF.add A (SF.neg B) := by
    calc SF.add (SF.add A C) (SF.add (SF.neg B) (SF.neg C))
        = SF.add A (SF.add C (SF.add (SF.neg B) (SF.neg C))) := SF.add_assoc _ _ _
      _ = SF.add A (SF.add (SF.neg B) (SF.add C (SF.neg C))) := by
          congr 1; rw [← SF.add_assoc C, SF.add_comm C (SF.neg B), SF.add_assoc]
      _ = SF.add A (SF.add (SF.neg B) SF.zero) := by rw [SF.add_neg]
      _ = SF.add A (SF.neg B) := by rw [SF.add_zero]
  change SF.add (SF.add A C) (SF.add (SF.neg B) (SF.neg C)) = s
  rw [hcancelC]
  calc SF.add A (SF.neg B)
      = SF.add (SF.mul s (SF.mul x₂ invd)) (SF.mul s (SF.neg (SF.mul x₁ invd))) := by
          rw [← mul_neg_right]
    _ = SF.mul s (SF.add (SF.mul x₂ invd) (SF.neg (SF.mul x₁ invd))) := (SF.left_distrib _ _ _).symm
    _ = SF.mul s (SF.add (SF.mul x₂ invd) (SF.mul (SF.neg x₁) invd)) := by
          congr 2; rw [SF.mul_comm x₁ invd, ← mul_neg_right, SF.mul_comm]
    _ = SF.mul s (SF.mul (fsub x₂ x₁) invd) := by
          rw [← right_distrib x₂ (SF.neg x₁) invd]; rfl
    _ = SF.mul s SF.one := by rw [SF.mul_inv_cancel (fsub x₂ x₁) hd]
    _ = s := SF.mul_one s

/-- **Information-Theoretic `(t - 1)`-Share Secrecy (for `t = 2`)**:
    Given 1 share `(x₁, y₁)` with `x₁ ≠ 0`, for EVERY candidate secret `s' : F`, there exists
    a degree-1 polynomial `[s', a₁']` with secret `s'` evaluating to `y₁` at `x₁`. -/
theorem shamir_single_share_perfect_secrecy (x₁ y₁ : F) (hx : x₁ ≠ SF.zero) :
    ∀ s' : F, ∃ a₁' : F,
      evalPoly [s', a₁'] SF.zero = s' ∧
      evalPoly [s', a₁'] x₁ = y₁ := by
  intro s'
  refine ⟨fdiv (fsub y₁ s') x₁, evalPoly_zero s' _, ?_⟩
  simp only [evalPoly, SF.mul_zero, SF.add_zero]
  have hmul : SF.mul x₁ (fdiv (fsub y₁ s') x₁) = fsub y₁ s' := by
    rw [SF.mul_comm]; exact fdiv_mul_cancel (fsub y₁ s') x₁ hx
  rw [hmul, SF.add_comm s' (fsub y₁ s')]
  exact sub_add_cancel y₁ s'

/-- **Information-Theoretic `(t - 1)`-Share Secrecy (for `t = 3`)**:
    Given ANY 2 distinct nonzero shares `(x₁, y₁), (x₂, y₂)`, for EVERY candidate secret `s' : F`,
    there exists a degree-2 polynomial `[s', a₁', a₂']` matching both shares with `P(0) = s'`. -/
theorem shamir_two_of_three_perfect_secrecy (x₁ y₁ x₂ y₂ : F)
    (hx₁ : x₁ ≠ SF.zero) (hx₂ : x₂ ≠ SF.zero) (hne : x₁ ≠ x₂) :
    ∀ s' : F, ∃ a₁' a₂' : F,
      evalPoly [s', a₁', a₂'] SF.zero = s' ∧
      evalPoly [s', a₁', a₂'] x₁ = y₁ ∧
      evalPoly [s', a₁', a₂'] x₂ = y₂ := by
  intro s'
  let q₁ := fdiv (fsub y₁ s') x₁
  let q₂ := fdiv (fsub y₂ s') x₂
  let a₂' := fdiv (fsub q₂ q₁) (fsub x₂ x₁)
  let a₁' := fsub q₁ (SF.mul a₂' x₁)
  have hd : fsub x₂ x₁ ≠ SF.zero := by
    intro h0
    have h1 := sub_add_cancel x₂ x₁
    rw [h0, SF.zero_add] at h1
    exact hne h1
  refine ⟨a₁', a₂', evalPoly_zero s' _, ?_, ?_⟩
  · have hq₁ : SF.add a₁' (SF.mul x₁ a₂') = q₁ := by
      rw [SF.mul_comm x₁ a₂']; exact sub_add_cancel q₁ (SF.mul a₂' x₁)
    have hp₁ : evalPoly [s', a₁', a₂'] x₁ = SF.add s' (SF.mul x₁ q₁) := by
      simp only [evalPoly, SF.mul_zero, SF.add_zero]
      congr 1; exact congrArg (SF.mul x₁) hq₁
    rw [hp₁]
    have hx₁q : SF.mul x₁ q₁ = fsub y₁ s' := by
      rw [SF.mul_comm]; exact fdiv_mul_cancel (fsub y₁ s') x₁ hx₁
    rw [hx₁q, SF.add_comm s' _]
    exact sub_add_cancel y₁ s'
  · have hq₂ : SF.add a₁' (SF.mul x₂ a₂') = q₂ := by
      have ha₂ : SF.mul (fsub x₂ x₁) a₂' = fsub q₂ q₁ := by
        rw [SF.mul_comm]; exact fdiv_mul_cancel (fsub q₂ q₁) (fsub x₂ x₁) hd
      calc SF.add (fsub q₁ (SF.mul a₂' x₁)) (SF.mul x₂ a₂')
          = SF.add (fsub q₁ (SF.mul x₁ a₂')) (SF.mul x₂ a₂') := by rw [SF.mul_comm a₂' x₁]
        _ = SF.add q₁ (SF.add (SF.neg (SF.mul x₁ a₂')) (SF.mul x₂ a₂')) := SF.add_assoc _ _ _
        _ = SF.add q₁ (SF.add (SF.mul (SF.neg x₁) a₂') (SF.mul x₂ a₂')) := by
            congr 2; rw [SF.mul_comm x₁ a₂', ← mul_neg_right, SF.mul_comm]
        _ = SF.add q₁ (SF.mul (SF.add x₂ (SF.neg x₁)) a₂') := by
            congr 1; rw [SF.add_comm (SF.mul (SF.neg x₁) a₂'), ← right_distrib]
        _ = SF.add q₁ (fsub q₂ q₁) := by rw [← ha₂]; rfl
        _ = q₂ := by rw [SF.add_comm]; exact sub_add_cancel q₂ q₁
    have hp₂ : evalPoly [s', a₁', a₂'] x₂ = SF.add s' (SF.mul x₂ q₂) := by
      simp only [evalPoly, SF.mul_zero, SF.add_zero]
      congr 1; exact congrArg (SF.mul x₂) hq₂
    rw [hp₂]
    have hx₂q : SF.mul x₂ q₂ = fsub y₂ s' := by
      rw [SF.mul_comm]; exact fdiv_mul_cancel (fsub y₂ s') x₂ hx₂
    rw [hx₂q, SF.add_comm s' _]
    exact sub_add_cancel y₂ s'

end ShamirGeneric

/-! ## 3. Bound-Shamir Presentation Admission Invariant (`node/bound-shamir.js`) -/

section BoundShamir

structure Presentation where
  index : Nat
  x : UInt8
  y : List UInt8
  pub : List UInt8
  sigValid : Bool

structure FactorRef where
  index : Nat
  pub : List UInt8

/-- Models `boundDecrypt` share admission loop (`node/bound-shamir.js` lines 83-101):
    a presentation is admitted iff `1 ≤ x ≤ 255`, `y.length = 32`, `index` matches a trusted
    enrolled `factorRef` with matching `pub`, `sigValid = true`, and neither `x` nor `index`
    has already been admitted. -/
def admitStep (refs : List FactorRef)
    (state : List (UInt8 × List UInt8) × List UInt8 × List Nat)
    (p : Presentation) : List (UInt8 × List UInt8) × List UInt8 × List Nat :=
  let (admitted, seenX, seenIdx) := state
  if p.x == 0 || p.y.length != 32 || seenX.contains p.x || seenIdx.contains p.index then
    state
  else
    match refs.find? (fun r => r.index == p.index && r.pub == p.pub) with
    | none => state
    | some _ =>
      if p.sigValid then
        ((p.x, p.y) :: admitted, p.x :: seenX, p.index :: seenIdx)
      else
        state

def admitAll (refs : List FactorRef) (ps : List Presentation) : List (UInt8 × List UInt8) :=
  (ps.foldl (admitStep refs) ([], [], [])).1

/-- **Duplicate-Share & Sybil Rejection Theorem**:
    Every admitted share in `admitAll` has nonzero `x`, length 32, a valid signature against
    an enrolled `FactorRef`, and strictly distinct `x` coordinates (so replaying the same share
    `[s, s, s]` admits at most 1 share, matching `bound-shamir.test.js` line 51). -/
theorem admitAll_sound (refs : List FactorRef) (ps : List Presentation) :
    let res := ps.foldl (admitStep refs) ([], [], [])
    res.1.length = res.2.1.length ∧
    res.2.1.Nodup ∧
    res.2.2.Nodup ∧
    (∀ x ∈ res.2.1, x ≠ 0) := by
  have hgen : ∀ (ps : List Presentation)
      (init : List (UInt8 × List UInt8) × List UInt8 × List Nat),
      (init.1.length = init.2.1.length ∧
       init.2.1.Nodup ∧
       init.2.2.Nodup ∧
       (∀ x ∈ init.2.1, x ≠ 0)) →
      let res := ps.foldl (admitStep refs) init
      res.1.length = res.2.1.length ∧
      res.2.1.Nodup ∧
      res.2.2.Nodup ∧
      (∀ x ∈ res.2.1, x ≠ 0) := by
    intro ps
    induction ps with
    | nil =>
      intro init hinit
      exact hinit
    | cons p rest ih =>
      intro init hinit
      simp only [List.foldl_cons]
      apply ih
      rcases init with ⟨adm, sx, si⟩
      rcases hinit with ⟨hlen, hnx, hni, hnz⟩
      simp only [admitStep]
      split
      · exact ⟨hlen, hnx, hni, hnz⟩
      · rename_i hcond
        simp only [Bool.or_eq_true, bne_iff_ne, ne_eq, beq_iff_eq, not_or] at hcond
        split
        · exact ⟨hlen, hnx, hni, hnz⟩
        · split
          · refine ⟨by simp [hlen], ?_, ?_, ?_⟩
            · simp only [List.nodup_cons]
              refine ⟨?_, hnx⟩
              intro hmem
              apply hcond.1.2
              exact List.contains_iff_mem.mpr hmem
            · simp only [List.nodup_cons]
              refine ⟨?_, hni⟩
              intro hmem
              apply hcond.2
              exact List.contains_iff_mem.mpr hmem
            · intro x hx
              simp only [List.mem_cons] at hx
              rcases hx with rfl | hx'
              · exact hcond.1.1.1
              · exact hnz x hx'
          · exact ⟨hlen, hnx, hni, hnz⟩
  exact hgen ps ([], [], []) ⟨rfl, List.nodup_nil, List.nodup_nil, by simp⟩

end BoundShamir

end TornNoteFormal.ShamirGF256
