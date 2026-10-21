import SchoofPsi3DiscriminantMatrix
import SchoofTorsionRing

/-! Connect the proved quartic determinant formula to Mathlib's classical
    three-division polynomial on the short Weierstrass curve. -/
namespace Cryptopals.SchoofPsi3ActualDiscriminant

open Polynomial
open Cryptopals.SchoofPsi3DiscriminantMatrix
open Cryptopals.SchoofTorsionRing

theorem hostPsi3_eq_depressedQuartic
    {R : Type*} [CommRing R] (a b : R) :
    hostPsi3 a b = depressedQuartic 3 (6 * a) (12 * b) (-a ^ 2) := by
  unfold hostPsi3 depressedQuartic
  ring

theorem shortCurve_psi3_discr
    {R : Type*} [CommRing R] (a b : R) (three : (3 : R) ≠ 0) :
    ((shortCurve a b).preΨ (3 : ℤ)).discr =
      -3 * (48 * (4 * a ^ 3 + 27 * b ^ 2)) ^ 2 := by
  rw [WeierstrassCurve.preΨ_three, ← hostPsi3_eq_classical,
    hostPsi3_eq_depressedQuartic]
  exact psi3_polynomial_discr a b three

/-- On a nonsingular short curve in characteristic other than two or
    three, the actual classical psi_3 discriminant has square class -3.
    The nonzero square witness is explicit. -/
theorem shortCurve_psi3_discr_minus_three_square_class
    {K : Type*} [Field K] (a b : K)
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0) :
    ∃ witness : K, witness ≠ 0 ∧
      ((shortCurve a b).preΨ (3 : ℤ)).discr = -3 * witness ^ 2 := by
  have fortyEight : (48 : K) ≠ 0 := by
    have identity : (48 : K) = (2 : K) ^ 4 * 3 := by ring
    rw [identity]
    exact mul_ne_zero (pow_ne_zero _ two) three
  refine ⟨48 * (4 * a ^ 3 + 27 * b ^ 2),
    mul_ne_zero fortyEight nonsingular, ?_⟩
  exact shortCurve_psi3_discr a b three

end Cryptopals.SchoofPsi3ActualDiscriminant
