import Mathlib.Tactic

/-! The exact exponent identity used by the level-three Elkies sign test. -/
namespace Cryptopals.SEAThreeEulerSign

theorem odd_power_from_square
    {R : Type*} [CommSemiring R]
    (p : ℕ) (odd : p % 2 = 1) (y : R) :
    y ^ p = y * (y ^ 2) ^ ((p - 1) / 2) := by
  have exponent : p = 1 + 2 * ((p - 1) / 2) := by omega
  conv_lhs => rw [exponent]
  rw [pow_add, pow_mul]
  ring

theorem square_fixed_euler_sign_square_one
    {K : Type*} [Field K]
    (p : ℕ) (odd : p % 2 = 1)
    (u : K) (nonzero : u ≠ 0)
    (fixed : u ^ p = u) :
    (u ^ ((p - 1) / 2)) ^ 2 = 1 := by
  have exponent : p = 1 + 2 * ((p - 1) / 2) := by omega
  have power : u ^ (2 * ((p - 1) / 2)) = 1 := by
    rw [exponent, pow_add, pow_one] at fixed
    have h : u * u ^ (2 * ((p - 1) / 2)) = u * 1 := by
      rw [fixed]
      ring
    exact (mul_left_cancel₀ nonzero h)
  rw [← pow_mul, Nat.mul_comm]
  exact power

theorem square_fixed_euler_sign_eq_one_or_neg_one
    {K : Type*} [Field K]
    (p : ℕ) (odd : p % 2 = 1)
    (u : K) (nonzero : u ≠ 0)
    (fixed : u ^ p = u) :
    u ^ ((p - 1) / 2) = 1 ∨ u ^ ((p - 1) / 2) = -1 := by
  have square := square_fixed_euler_sign_square_one p odd u nonzero fixed
  exact sq_eq_one_iff.mp square

theorem short_curve_rhs_fixed
    {K : Type*} [Field K]
    (p : ℕ) [Fact p.Prime] [CharP K p]
    (a b : ℤ) (x : K) (fixed : x ^ p = x) :
    (x ^ 3 + (a : K) * x + (b : K)) ^ p =
      x ^ 3 + (a : K) * x + (b : K) := by
  change (frobenius K p) (x ^ 3 + (a : K) * x + (b : K)) = _
  rw [map_add, map_add, map_pow, map_mul, map_intCast, map_intCast]
  simpa only [frobenius_def] using congrArg
    (fun value : K => value ^ 3 + (a : K) * value + (b : K)) fixed

/-- For a rational x-coordinate, Euler's symbol of the curve right-hand
    side is exactly the sign of Frobenius on either point above x. -/
theorem frobenius_y_sign_of_fixed_x
    {K : Type*} [Field K]
    (p : ℕ) [Fact p.Prime] [CharP K p]
    (odd : p % 2 = 1)
    (a b : ℤ) (x y : K)
    (xFixed : x ^ p = x)
    (yNonzero : y ≠ 0)
    (onCurve : y ^ 2 = x ^ 3 + (a : K) * x + (b : K)) :
    let symbol := (x ^ 3 + (a : K) * x + (b : K)) ^ ((p - 1) / 2)
    y ^ p = y * symbol ∧ (symbol = 1 ∨ symbol = -1) := by
  dsimp
  let u := x ^ 3 + (a : K) * x + (b : K)
  have uNonzero : u ≠ 0 := by
    change x ^ 3 + (a : K) * x + (b : K) ≠ 0
    rw [← onCurve]
    exact pow_ne_zero _ yNonzero
  have uFixed : u ^ p = u := short_curve_rhs_fixed p a b x xFixed
  constructor
  · rw [← onCurve]
    exact odd_power_from_square p odd y
  · exact square_fixed_euler_sign_eq_one_or_neg_one
      p odd u uNonzero uFixed

end Cryptopals.SEAThreeEulerSign
