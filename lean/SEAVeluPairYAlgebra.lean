import Mathlib.Tactic

set_option autoImplicit false

/-! Rational y-coordinate correction for one opposite-point Vélu pair.
This is field algebra; transporting it to the actual finite quotient is
the next geometric step. -/
namespace Cryptopals.SEAVeluPairYAlgebra

noncomputable def translatedY
    {F : Type*} [Field F] (X Y u v : F) : F :=
  let slope := (Y - v) / (X - u)
  slope * (X - (slope ^ 2 - X - u)) - Y

theorem opposite_pair_y_rational
    {F : Type*} [Field F] (a b X Y u v : F)
    (source : Y ^ 2 = X ^ 3 + a * X + b)
    (kernel : v ^ 2 = u ^ 3 + a * u + b)
    (distinct : X ≠ u) :
    translatedY X Y u v + translatedY X Y u (-v) =
      Y * (-(2 * (3 * u ^ 2 + a) / (X - u) ^ 2) -
        8 * (u ^ 3 + a * u + b) / (X - u) ^ 3) := by
  have hsub : X - u ≠ 0 := sub_ne_zero.mpr distinct
  unfold translatedY
  field_simp
  linear_combination -2 * Y * source - 6 * Y * kernel

end Cryptopals.SEAVeluPairYAlgebra
