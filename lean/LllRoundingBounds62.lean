import LllRawPairBounds62
import LllNearestInteger62

set_option autoImplicit false

/-! Bounds on every integer temporary of the source nearest-integer
routine: absolute numerator, quotient, remainder, doubled remainder,
incremented quotient and signed result. -/
namespace Cryptopals.LllRoundingBounds62

open LllRationalPair62 LllRawPairBounds62 LllNearestInteger62

theorem quotient_limits (numerator denominator : Int) (nonnegative : 0 ≤ numerator) (positive : 0 < denominator) :
    0 ≤ numerator / denominator ∧ numerator / denominator ≤ numerator := by
  have quotientNonnegative := Int.ediv_nonneg nonnegative (le_of_lt positive)
  have remainderNonnegative := Int.emod_nonneg numerator (ne_of_gt positive)
  have decomposition := Int.emod_add_ediv_mul numerator denominator
  have scaled : numerator / denominator ≤ numerator / denominator * denominator :=
    le_mul_of_one_le_right quotientNonnegative (by omega)
  exact ⟨quotientNonnegative, by linarith⟩

theorem magnitude_increment_bound (numerator denominator : Int) :
    magnitude numerator denominator ≤ numerator / denominator + 1 := by
  unfold magnitude
  split <;> omega

theorem round_abs_magnitude (pair : Pair) (positive : 0 < pair.denominator) :
    |round pair| = magnitude |pair.numerator| pair.denominator := by
  have nonnegative := magnitude_nonnegative |pair.numerator| pair.denominator (abs_nonneg _) positive
  by_cases negative : pair.numerator < 0 <;>
    simp only [round, negative, ite_true, ite_false, abs_neg, abs_of_nonneg nonnegative]

theorem round_height (pair : Pair) (bits : Nat) (bounded : Height pair bits) (positive : 0 < pair.denominator) :
    |round pair| ≤ (2 : Int) ^ (bits + 1) := by
  rw [round_abs_magnitude pair positive]
  have quotient := (quotient_limits |pair.numerator| pair.denominator (abs_nonneg _) positive).2
  have increment := magnitude_increment_bound |pair.numerator| pair.denominator
  have powerOne : (1 : Int) ≤ 2 ^ bits := one_le_pow₀ (by norm_num)
  rw [pow_succ]
  linarith [bounded.1]

theorem quotient_remainder_binary (pair : Pair) (bits : Nat) (bounded : Height pair bits) (positive : 0 < pair.denominator) :
    0 ≤ |pair.numerator| / pair.denominator ∧ |pair.numerator| / pair.denominator ≤ (2 : Int) ^ bits ∧
      0 ≤ |pair.numerator| % pair.denominator ∧ |pair.numerator| % pair.denominator < pair.denominator := by
  have quotient := quotient_limits |pair.numerator| pair.denominator (abs_nonneg _) positive
  exact ⟨quotient.1, le_trans quotient.2 bounded.1,
    Int.emod_nonneg _ (ne_of_gt positive), Int.emod_lt_of_pos _ positive⟩

theorem doubled_remainder_binary (pair : Pair) (bits : Nat) (bounded : Height pair bits) (positive : 0 < pair.denominator) :
    0 ≤ 2 * (|pair.numerator| % pair.denominator) ∧
      2 * (|pair.numerator| % pair.denominator) ≤ (2 : Int) ^ (bits + 1) := by
  have remainderNonnegative := Int.emod_nonneg |pair.numerator| (ne_of_gt positive)
  have remainderLess := Int.emod_lt_of_pos |pair.numerator| positive
  have denominatorBound : pair.denominator ≤ (2 : Int) ^ bits := by
    simpa only [abs_of_pos positive] using bounded.2
  rw [pow_succ]
  constructor <;> nlinarith

end Cryptopals.LllRoundingBounds62
