import Mathlib.RingTheory.Derivation.Basic
import Mathlib.Tactic

set_option autoImplicit false

/-! Algebraic differential calculation behind the short curve's raw
parameter `s=-x/y`. This can later be instantiated in the completed
Laurent field after constructing the completion map. -/
namespace Cryptopals.SEAElkiesRawDifferentialAlgebra

theorem raw_coordinates_satisfy_short_curve
    {F : Type*} [Field F] (a b s u : F)
    (hs : s ≠ 0) (hu : u ≠ 0)
    (unitEquation : u = 1 + a * s ^ 4 * u ^ 2 + b * s ^ 6 * u ^ 3) :
    (-1 / (s ^ 3 * u)) ^ 2 =
      (1 / (s ^ 2 * u)) ^ 3 + a * (1 / (s ^ 2 * u)) + b := by
  field_simp [hs, hu]
  linear_combination unitEquation

theorem raw_coordinate_differential
    {k F : Type*} [Field k] [Field F] [Algebra k F]
    (D : Derivation k F F) (s u : F)
    (hs : s ≠ 0) (hu : u ≠ 0) (h2 : (2 : F) ≠ 0)
    (parameter : D s = 1) :
    D (1 / (s ^ 2 * u)) =
      2 * (-1 / (s ^ 3 * u)) * (1 + s * D u / (2 * u)) := by
  rw [one_div, D.leibniz_inv, D.leibniz, D.leibniz_pow, parameter]
  simp only [smul_eq_mul, mul_one]
  field_simp [hs, hu, h2]
  ring

end Cryptopals.SEAElkiesRawDifferentialAlgebra
