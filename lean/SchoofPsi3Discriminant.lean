import SEAThree

/-! The exact depressed-quartic discriminant specialization of the
    three-division polynomial `3X^4 + 6aX^2 + 12bX - a^2`. The separate
    bridge to `Polynomial.discr` and the Frobenius-permutation sign remain
    open; this file proves the coefficient algebra without assumptions. -/
namespace Cryptopals.SchoofPsi3Discriminant

def depressedQuarticDiscriminant {R : Type*} [CommRing R]
    (leading quadratic linear constant : R) : R :=
    256 * leading ^ 3 * constant ^ 3
    - 128 * leading ^ 2 * quadratic ^ 2 * constant ^ 2
    + 144 * leading ^ 2 * quadratic * linear ^ 2 * constant
    - 27 * leading ^ 2 * linear ^ 4
    + 16 * leading * quadratic ^ 4 * constant
    - 4 * leading * quadratic ^ 3 * linear ^ 2

theorem psi3_discriminant_algebra {R : Type*} [CommRing R]
    (a b : R) :
    depressedQuarticDiscriminant 3 (6 * a) (12 * b) (-a ^ 2) =
      -6912 * (4 * a ^ 3 + 27 * b ^ 2) ^ 2 := by
  unfold depressedQuarticDiscriminant
  ring

theorem psi3_discriminant_as_minus_three_square
    {R : Type*} [CommRing R] (a b : R) :
    depressedQuarticDiscriminant 3 (6 * a) (12 * b) (-a ^ 2) =
      -3 * (48 * (4 * a ^ 3 + 27 * b ^ 2)) ^ 2 := by
  rw [psi3_discriminant_algebra]
  ring

end Cryptopals.SchoofPsi3Discriminant
