import P256RawPointOps
import Mathlib.Algebra.CharP.Basic

set_option autoImplicit false

/-! Decode the actual raw Montgomery values into any field of characteristic
p. The exact addition/subtraction range gates are hypotheses; multiplication
and conditional halving are valid on the full bounded raw domain. -/
namespace Cryptopals.P256FieldPrimitives

open P256CarryFault (prime limbModulus)

variable {F : Type*} [Field F] [CharP F prime]

def decode (value : Nat) : F := (value : F) / (limbModulus : F)

theorem modulus_nonzero : (limbModulus : F) ≠ 0 := by
  rw [Ne, CharP.cast_eq_zero_iff F prime]
  exact (by decide : ¬ prime ∣ limbModulus)

theorem two_nonzero : (2 : F) ≠ 0 := by
  change (2 : Nat).cast ≠ (0 : F)
  rw [Ne, CharP.cast_eq_zero_iff F prime]
  exact (by decide : ¬ prime ∣ 2)

theorem cast_mod (value : Nat) : ((value % prime : Nat) : F) = (value : F) :=
  (CharP.natCast_eq_natCast_mod F prime value).symm

theorem decode_add (left right : Nat) (safe : left + right < limbModulus + prime) :
    decode (P256RawAddition.addValue left right) = (decode left : F) + decode right := by
  have congruence := P256RawAddition.no_wrap_residue left right safe
  have casted : (P256RawAddition.addValue left right : F) = (left : F) + right := by
    simpa only [Nat.cast_add] using CharP.natCast_eq_natCast' F prime congruence
  simp only [decode, casted, add_div]

theorem decode_double (value : Nat) (safe : value + value < limbModulus + prime) :
    decode (P256RawAddition.addValue value value) = (decode value : F) + decode value :=
  decode_add value value safe

theorem decode_subtract (left right : Nat) (safe : right ≤ left + prime) :
    decode (P256RawSubtraction.rawValue left right) = (decode left : F) - decode right := by
  have bound : right ≤ left + 2 * prime := by omega
  have casted : (P256RawSubtraction.rawValue left right : F) = (left : F) - right := by
    have equality : (P256RawSubtraction.rawValue left right : F) = ((left + 2 * prime - right : Nat) : F) :=
      CharP.natCast_eq_natCast' F prime (P256RawSubtraction.no_wrap_residue left right safe)
    rw [Nat.cast_sub bound,
      Nat.cast_add, Nat.cast_mul, CharP.cast_eq_zero F prime] at equality
    simpa only [mul_zero, add_zero] using equality
  simp only [decode, casted, sub_div]

theorem decode_multiply (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    decode (P256RawPointOps.multiply left right) = (decode left : F) * decode right := by
  have equation : (limbModulus : F) * (P256RawPointOps.multiply left right : F) = (left : F) * right := by
    simpa only [Nat.cast_mul] using CharP.natCast_eq_natCast' F prime (P256RawPointOps.multiply_residue left right leftBound rightBound)
  unfold decode
  field_simp [modulus_nonzero (F := F)]
  linear_combination equation

theorem decode_square (value : Nat) (within : value < limbModulus) :
    decode (P256RawPointOps.multiply value value) = (decode value : F) ^ 2 := by
  rw [decode_multiply value value within within, pow_two]

theorem decode_half (value : Nat) :
    decode (P256HalfWords.halfValue value) = (decode value : F) / 2 := by
  have equation : (2 : F) * (P256HalfWords.halfValue value : F) = (value : F) := by
    simpa only [Nat.cast_mul, Nat.cast_ofNat] using CharP.natCast_eq_natCast' F prime (P256HalfWords.residue value)
  unfold decode
  field_simp [modulus_nonzero (F := F), two_nonzero (F := F)]
  linear_combination equation

theorem decode_injective_mod (left right : Nat) : (decode left : F) = decode right ↔ left % prime = right % prime := by
  rw [decode, decode, div_left_inj' (modulus_nonzero (F := F)), CharP.natCast_eq_natCast F prime]
  rfl

end Cryptopals.P256FieldPrimitives
