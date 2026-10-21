import SEAComplexSecantAlgebra

import Mathlib.Tactic

set_option autoImplicit false

/-! A cancellation-free form of the secant x-coordinate near the lattice
origin. It isolates the `-2 b y` term that determines the first-order
translation limit; the analytic Laurent-limit step remains separate. -/
namespace Cryptopals.SEAComplexSecantAsymptotic

theorem secant_x_sub_fixed_value (x y a b A B : ℂ)
    (hx : y ^ 2 = 4 * x ^ 3 - A * x - B)
    (ha : b ^ 2 = 4 * a ^ 3 - A * a - B)
    (hd : x ≠ a) :
    ((y - b) / (2 * (x - a))) ^ 2 - x - 2 * a =
      ((12 * a ^ 2 - A) * x - 4 * a ^ 3 - A * a -
        2 * B - 2 * b * y) / (4 * (x - a) ^ 2) := by
  have hdiff : x - a ≠ 0 := sub_ne_zero.mpr hd
  field_simp
  linear_combination 4 * hx + 4 * ha

end Cryptopals.SEAComplexSecantAsymptotic
