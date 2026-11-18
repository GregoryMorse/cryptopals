import Mathlib.Data.Nat.Prime.Basic
import Mathlib.Algebra.Ring.Parity
import Mathlib.Algebra.Field.Rat
import Mathlib.Tactic.NormNum

set_option autoImplicit false
set_option Elab.async false

/-! Arithmetic checks behind the local representative, product-parity,
and affine tangent errata. -/
namespace Cryptopals.ErrataArithmeticChecks

theorem normalization_changes_cube :
    (3 : Nat) ^ 3 % 19 = 2 ^ 3 ∧ (3 : Nat) ^ 3 ≠ 2 ^ 3 := by
  decide

theorem odd_product_nonprime (p q : Nat) (pLarge : 1 < p) (qLarge : 1 < q)
    (pOdd : Odd p) (qOdd : Odd q) : Odd (p * q) ∧ ¬ (p * q).Prime := by
  refine ⟨pOdd.mul qOdd, fun prime => ?_⟩
  have factor := (Nat.dvd_prime prime).mp (show p ∣ p * q from ⟨q, rfl⟩)
  have strict : p < p * q := by
    simpa only [Nat.mul_one] using Nat.mul_lt_mul_of_pos_left qLarge (by omega : 0 < p)
  omega

theorem group_order_can_exceed_power_period :
    (2 : Nat) ^ 1 % 7 = 2 ^ 4 % 7 ∧ (1 : Nat) % 6 ≠ 4 % 6 := by
  decide

theorem affine_tangent_slope_iff {F : Type*} [Field F] (a x y slope : F) (nonzero : 2 * y ≠ 0) :
    (2 * y) * slope = 3 * x ^ 2 + a ↔ slope = (3 * x ^ 2 + a) / (2 * y) := by
  rw [mul_comm (2 * y) slope, eq_div_iff nonzero]

theorem doubling_precedence_counterexample :
    let a : ℚ := 1
    let b : ℚ := 4
    let x : ℚ := 0
    let y : ℚ := 2
    let correct := (3 * x ^ 2 + a) / (2 * y)
    let leftAssociative := ((3 * x ^ 2 + a) / 2) * y
    let xNext (slope : ℚ) := slope ^ 2 - 2 * x
    let yNext (slope : ℚ) := slope * (x - xNext slope) - y
    y ^ 2 = x ^ 3 + a * x + b ∧
      yNext correct ^ 2 = xNext correct ^ 3 + a * xNext correct + b ∧
      yNext leftAssociative ^ 2 ≠ xNext leftAssociative ^ 3 + a * xNext leftAssociative + b := by
  norm_num

end Cryptopals.ErrataArithmeticChecks
