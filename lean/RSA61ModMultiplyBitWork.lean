import EuclideanWorkBound
import Mathlib.Tactic.Positivity

set_option autoImplicit false
set_option Elab.async false

/-! Elementary bit-position price for one schoolbook multiplication
followed by remainder. It uses the repository's existing quadratic
division price. This is a declared arithmetic cost model, not machine time. -/
namespace Cryptopals.RSA61ModMultiplyBitWork

open EuclideanWorkBound

def modMultiplyPrice (left right modulus : Nat) : Nat :=
  left.size * right.size + divisionCharge (left * right) modulus + 1

theorem product_lt_256 (left right : Nat)
    (leftBound : left < 2 ^ 128) (rightBound : right < 2 ^ 128) :
    left * right < 2 ^ 256 := by
  calc
    left * right ≤ left * 2 ^ 128 :=
      Nat.mul_le_mul_left left rightBound.le
    _ < 2 ^ 128 * 2 ^ 128 :=
      Nat.mul_lt_mul_of_pos_right leftBound (by positivity)
    _ = 2 ^ 256 := by rw [← pow_add]

theorem mod_multiply_price_le_128 (left right modulus : Nat)
    (leftBound : left < 2 ^ 128)
    (rightBound : right < 2 ^ 128)
    (modulusBound : modulus < 2 ^ 128) :
    modMultiplyPrice left right modulus ≤ 279554 := by
  have leftSize : left.size ≤ 128 := Nat.size_le.mpr leftBound
  have rightSize : right.size ≤ 128 := Nat.size_le.mpr rightBound
  have productBound := product_lt_256 left right leftBound rightBound
  have widened : modulus < 2 ^ 256 :=
    modulusBound.trans (by norm_num)
  have division := division_charge_bound (left * right) modulus 256
    productBound widened
  unfold modMultiplyPrice
  nlinarith

end Cryptopals.RSA61ModMultiplyBitWork
