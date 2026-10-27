import SchoofCrtInverseWork
import SchoofTraceCRT
import Mathlib.Data.Int.Lemmas

set_option autoImplicit false

/-! Literal integer work of one canonical CRT update. Both appearances of
`modulus * ell` are charged. Signed remainder normalization and comparisons
are conservatively included for both hosts. No primality assumption is
needed for operand bounds or for a rejected inverse. -/
namespace Cryptopals.SchoofCrtStepWork

def charge (left right : Int) : Nat :=
  (left.natAbs.size + right.natAbs.size + 1) ^ 2

theorem charge_bound (left right : Int) (bits : Nat)
    (hl : left.natAbs.size ≤ bits) (hr : right.natAbs.size ≤ bits) :
    charge left right ≤ (2 * bits + 1) ^ 2 := by
  unfold charge
  nlinarith

theorem product_bits (left right leftBits rightBits : Nat)
    (hl : left.size ≤ leftBits) (hr : right.size ≤ rightBits) :
    (left * right).size ≤ leftBits + rightBits := by
  apply Nat.size_le.mpr
  rw [pow_add]
  exact (Nat.mul_le_mul_left left (Nat.le_of_lt (Nat.size_le.mp hr))).trans_lt
    (Nat.mul_lt_mul_of_pos_right (Nat.size_le.mp hl) (by positivity))

theorem signed_product_bits (left right : Int) (leftBits rightBits : Nat)
    (hl : left.natAbs.size ≤ leftBits) (hr : right.natAbs.size ≤ rightBits) :
    (left * right).natAbs.size ≤ leftBits + rightBits := by
  rw [Int.natAbs_mul]
  exact product_bits _ _ _ _ hl hr

theorem natural_difference_bits (left right leftBits rightBits : Nat)
    (hl : left.size ≤ leftBits) (hr : right.size ≤ rightBits) :
    ((left : Int) - right).natAbs.size ≤ leftBits + rightBits := by
  apply Nat.size_le.mpr
  apply Int.natAbs_coe_sub_coe_lt_of_lt
  · exact (Nat.size_le.mp hl).trans_le (Nat.pow_le_pow_right (by decide) (by omega))
  · exact (Nat.size_le.mp hr).trans_le (Nat.pow_le_pow_right (by decide) (by omega))

theorem canonical_bits (value : Int) (modulus bits : Nat)
    (canonical : 0 ≤ value ∧ value < (modulus : Int)) (hm : modulus.size ≤ bits) :
    value.natAbs.size ≤ bits := by
  have same : (value.natAbs : Int) = value := by
    rw [Int.natCast_natAbs, abs_of_nonneg canonical.1]
  have smaller : value.natAbs < modulus := by
    exact_mod_cast (show (value.natAbs : Int) < modulus by rw [same]; exact canonical.2)
  exact Nat.size_le.mpr (smaller.trans (Nat.size_le.mp hm))

def quotient (trace ell residue : Nat) (inverse : Int) : Int :=
  (((residue : Int) - trace) * inverse) % (ell : Int)

def numerator (trace modulus ell residue : Nat) (inverse : Int) : Int :=
  trace + (modulus : Int) * quotient trace ell residue inverse

theorem quotient_canonical (trace ell residue : Nat) (inverse : Int) (positive : 0 < ell) :
    0 ≤ quotient trace ell residue inverse ∧ quotient trace ell residue inverse < (ell : Int) :=
  ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ (by omega)⟩

theorem numerator_canonical (trace modulus ell residue : Nat) (inverse : Int)
    (ht : trace < modulus) (positive : 0 < ell) :
    0 ≤ numerator trace modulus ell residue inverse ∧
      numerator trace modulus ell residue inverse < ((modulus * ell : Nat) : Int) := by
  have q := quotient_canonical trace ell residue inverse positive
  have ht' : (trace : Int) < modulus := by exact_mod_cast ht
  have qm : quotient trace ell residue inverse ≤ (ell : Int) - 1 := by omega
  simp only [numerator, Nat.cast_mul]
  constructor
  · exact add_nonneg (by omega) (mul_nonneg (by omega) q.1)
  · nlinarith

theorem step_eq_numerator (trace modulus ell residue : Nat) (inverse : Int)
    (ht : trace < modulus) (positive : 0 < ell) :
    SchoofTraceCRT.crtStep trace modulus ell residue inverse =
      numerator trace modulus ell residue inverse := by
  have bounds := numerator_canonical trace modulus ell residue inverse ht positive
  change numerator trace modulus ell residue inverse % ((modulus : Int) * ell) = _
  exact Int.emod_eq_of_lt bounds.1 (by simpa only [Nat.cast_mul] using bounds.2)

def arithmeticCost (trace modulus ell residue : Nat) (inverse : Int) : Nat :=
  let delta := (residue : Int) - trace
  let product := delta * inverse
  let q := quotient trace ell residue inverse
  let scaled := (modulus : Int) * q
  let total := numerator trace modulus ell residue inverse
  charge residue trace + charge delta inverse + 2 * charge product ell +
    charge modulus q + charge trace scaled + 2 * charge modulus ell +
    2 * charge total ((modulus * ell : Nat) : Int) +
    8 * (modulus.size + ell.size + 1) + 40

def budget (modulusBits ellBits : Nat) : Nat :=
  10 * (2 * (modulusBits + 2 * ellBits) + 1) ^ 2 +
    8 * (modulusBits + ellBits + 1) + 40

/-- All actual integer temporaries, before either remainder is applied. -/
theorem intermediate_bounds (trace modulus ell residue : Nat) (inverse : Int)
    (ht : trace < modulus) (positive : 0 < ell) (hr : residue < ell)
    (hi : 0 ≤ inverse ∧ inverse < (ell : Int))
    (modulusBits ellBits : Nat) (hm : modulus.size ≤ modulusBits) (he : ell.size ≤ ellBits) :
    ((residue : Int) - trace).natAbs.size ≤ modulusBits + ellBits ∧
    (((residue : Int) - trace) * inverse).natAbs.size ≤ modulusBits + 2 * ellBits ∧
    (quotient trace ell residue inverse).natAbs.size ≤ ellBits ∧
    ((modulus : Int) * quotient trace ell residue inverse).natAbs.size ≤ modulusBits + ellBits ∧
    (numerator trace modulus ell residue inverse).natAbs.size ≤ modulusBits + ellBits ∧
    (modulus * ell).size ≤ modulusBits + ellBits := by
  have tb := (Nat.size_le_size (Nat.le_of_lt ht)).trans hm
  have rb := (Nat.size_le_size (Nat.le_of_lt hr)).trans he
  have ib := canonical_bits inverse ell ellBits hi he
  have db := natural_difference_bits residue trace ellBits modulusBits rb tb
  have db' : ((residue : Int) - trace).natAbs.size ≤ modulusBits + ellBits := by omega
  have pb := signed_product_bits _ inverse (modulusBits + ellBits) ellBits db' ib
  have qb := canonical_bits _ ell ellBits (quotient_canonical trace ell residue inverse positive) he
  have mb := product_bits modulus ell modulusBits ellBits hm he
  have sb := signed_product_bits (modulus : Int) _ modulusBits ellBits
    (by simpa only [Int.natAbs_natCast] using hm) qb
  have nb := canonical_bits _ (modulus * ell) (modulusBits + ellBits)
    (numerator_canonical trace modulus ell residue inverse ht positive) mb
  exact ⟨db', by omega, qb, sb, nb, mb⟩

theorem arithmetic_cost_bound (trace modulus ell residue : Nat) (inverse : Int)
    (ht : trace < modulus) (positive : 0 < ell) (hr : residue < ell)
    (hi : 0 ≤ inverse ∧ inverse < (ell : Int))
    (modulusBits ellBits : Nat) (hm : modulus.size ≤ modulusBits) (he : ell.size ≤ ellBits) :
    arithmeticCost trace modulus ell residue inverse ≤ budget modulusBits ellBits := by
  obtain ⟨db, pb, qb, sb, nb, mb⟩ :=
    intermediate_bounds trace modulus ell residue inverse ht positive hr hi modulusBits ellBits hm he
  have tb := (Nat.size_le_size (Nat.le_of_lt ht)).trans hm
  have rb := (Nat.size_le_size (Nat.le_of_lt hr)).trans he
  have ib := canonical_bits inverse ell ellBits hi he
  let h := modulusBits + 2 * ellBits
  have c1 := charge_bound (residue : Int) trace h (by simpa only [Int.natAbs_natCast] using (show residue.size ≤ h by omega))
    (by simpa only [Int.natAbs_natCast] using (show trace.size ≤ h by omega))
  have c2 := charge_bound ((residue : Int) - trace) inverse h (by omega) (by omega)
  have c3 := charge_bound (((residue : Int) - trace) * inverse) ell h pb
    (by simpa only [Int.natAbs_natCast] using (show ell.size ≤ h by omega))
  have c4 := charge_bound modulus (quotient trace ell residue inverse) h
    (by simpa only [Int.natAbs_natCast] using (show modulus.size ≤ h by omega)) (by omega)
  have c5 := charge_bound trace ((modulus : Int) * quotient trace ell residue inverse) h
    (by simpa only [Int.natAbs_natCast] using (show trace.size ≤ h by omega)) (by omega)
  have c6 := charge_bound modulus ell h
    (by simpa only [Int.natAbs_natCast] using (show modulus.size ≤ h by omega))
    (by simpa only [Int.natAbs_natCast] using (show ell.size ≤ h by omega))
  have c7 := charge_bound (numerator trace modulus ell residue inverse) ((modulus * ell : Nat) : Int) h
    (by omega) (by simpa only [Int.natAbs_natCast] using (show (modulus * ell).size ≤ h by omega))
  unfold arithmeticCost budget
  dsimp only
  dsimp only [h] at c1 c2 c3 c4 c5 c6 c7
  omega

end Cryptopals.SchoofCrtStepWork
