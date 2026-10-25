import P256ScalarGroupPrimitives
import P256ScalarIntegerBounds

set_option autoImplicit false

/-! Infinity propagates through the raw z coordinates even when discarded
x/y arithmetic fails a field-range check. -/
namespace Cryptopals.P256ScalarInfinity

open P256PointAlgebra (Point)
open P256CarryFault P256FieldPrimitives P256ScalarGroupPrimitives

def Zero (point : Point Nat) : Prop := point.z % prime = 0

theorem bounded_zero_multiple (value : Nat) (within : value < limbModulus) (zero : value % prime = 0) : value ≤ prime := by
  have division := Nat.mod_add_div value prime
  have size : limbModulus < 2 * prime := by decide
  dsimp only [prime, limbModulus] at within zero division size ⊢
  omega

variable {F : Type*} [Field F] [CharP F prime]
include F

theorem multiply_zero (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus)
    (zero : left % prime = 0 ∨ right % prime = 0) : P256RawPointOps.multiply left right % prime = 0 := by
  apply (decode_zero_iff (F := F) _).1
  rw [decode_multiply _ _ leftBound rightBound]
  rcases zero with zero | zero
  · rw [(decode_zero_iff (F := F) left).2 zero, zero_mul]
  · rw [(decode_zero_iff (F := F) right).2 zero, mul_zero]

theorem double_zero (input : Point Nat) (within : P256TableRaw.IntegerBound input) (zero : Zero input) :
    Zero (P256TableRaw.integers.double input) := by
  let product := P256RawPointOps.multiply input.z input.y
  have productBound : product < limbModulus := P256RawPointOps.multiply_bounded _ _ within.2.2 within.2.1
  have productZero : product % prime = 0 := multiply_zero (F := F) _ _ within.2.2 within.2.1 (Or.inl zero)
  have productSmall := bounded_zero_multiple product productBound productZero
  have size : prime < limbModulus := prime_lt_limb
  have safe : product + product < limbModulus + prime := by omega
  apply (decode_zero_iff (F := F) _).1
  change (decode (P256RawAddition.addValue product product) : F) = 0
  rw [decode_double _ safe, (decode_zero_iff (F := F) product).2 productZero, zero_add]

theorem add_zero (left right : Point Nat) (leftBound : P256TableRaw.IntegerBound left)
    (rightBound : P256TableRaw.IntegerBound right) (zero : Zero left ∨ Zero right) :
    Zero (P256TableRaw.integers.add left right) := by
  let trace := P256AddAlgebra.calculate P256RawPointOps.integers left right
  have bounds := P256AddRaw.every_raw_value_bounded left right leftBound rightBound
  have productZero : trace.z12 % prime = 0 := multiply_zero (F := F) _ _ leftBound.2.2 rightBound.2.2 zero
  exact multiply_zero (F := F) trace.z12 trace.h bounds.z12.2 bounds.h.2 (Or.inl productZero)

end Cryptopals.P256ScalarInfinity
