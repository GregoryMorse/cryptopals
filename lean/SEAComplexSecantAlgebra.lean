import Mathlib.Tactic

set_option autoImplicit false

/-! The key algebra behind the analytic Weierstrass addition formula.
As one point moves along the cubic with `x' = y`, its secant slope to a
fixed point differentiates to `x - x₃`, where `x₃` is the chord's group-law
output coordinate. These are polynomial and field identities; identifying
the translated `℘` value with `x₃` remains a separate analytic step. -/
namespace Cryptopals.SEAComplexSecantAlgebra

theorem secant_numerator_identity (x y a b A B : ℂ)
    (hx : y ^ 2 = 4 * x ^ 3 - A * x - B)
    (ha : b ^ 2 = 4 * a ^ 3 - A * a - B) :
    2 * ((6 * x ^ 2 - A / 2) * (x - a) - (y - b) * y) =
      4 * (x - a) ^ 2 * (2 * x + a) - (y - b) ^ 2 := by
  linear_combination -hx + ha

theorem secant_slope_derivative_identity (x y a b A B : ℂ)
    (hx : y ^ 2 = 4 * x ^ 3 - A * x - B)
    (ha : b ^ 2 = 4 * a ^ 3 - A * a - B)
    (hd : x ≠ a) :
    ((6 * x ^ 2 - A / 2) * (x - a) - (y - b) * y) /
        (2 * (x - a) ^ 2) =
      2 * x + a - ((y - b) / (2 * (x - a))) ^ 2 := by
  have hdiff : x - a ≠ 0 := sub_ne_zero.mpr hd
  have hpoly := secant_numerator_identity x y a b A B hx ha
  field_simp
  linear_combination hpoly

end Cryptopals.SEAComplexSecantAlgebra
