import SEAComplexWeierstrassCurve
import Mathlib.NumberTheory.ModularForms.LevelOne.GradedRing
import Mathlib.Tactic

/-! Mathlib already proves that the level-one modular discriminant never
vanishes. This bridge isolates the missing analytic normalization of the
period-lattice Eisenstein sums: once `g₂` and `g₃` are identified with the
normalized `E₄` and `E₆`, nonsingularity follows without a new discriminant
assumption. The two normalization identities are explicit premises here. -/
namespace Cryptopals.SEAComplexModularDiscriminantBridge

open ModularForm
open SEAComplexAllQuotientPeriods

theorem periodPair_discriminant_ne_zero_of_normalization
    (L : PeriodPair) (z : UpperHalfPlane) (c : ℂ) (hc : c ≠ 0)
    (g₂_normalized : L.g₂ = 12 * c ^ 2 * E₄ z)
    (g₃_normalized : L.g₃ = 8 * c ^ 3 * E₆ z) :
    L.g₂ ^ 3 - 27 * L.g₃ ^ 2 ≠ 0 := by
  have eisenstein_difference : E₄ z ^ 3 - E₆ z ^ 2 ≠ 0 := by
    have modular_nonzero := ModularForm.discriminant_ne_zero z
    rw [ModularForm.discriminant_eq_E₄_cube_sub_E₆_sq] at modular_nonzero
    exact fun zero => modular_nonzero (by rw [zero]; norm_num)
  rw [g₂_normalized, g₃_normalized]
  have factor :
      (12 * c ^ 2 * E₄ z) ^ 3 - 27 * (8 * c ^ 3 * E₆ z) ^ 2 =
        1728 * c ^ 6 * (E₄ z ^ 3 - E₆ z ^ 2) := by ring
  rw [factor]
  exact mul_ne_zero (mul_ne_zero (by norm_num) (pow_ne_zero _ hc))
    eisenstein_difference

theorem quotientCurve_isElliptic_of_modular_normalization
    (τ : UpperHalfPlane) (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (index : Option (Fin ell))
    (z : UpperHalfPlane) (c : ℂ) (hc : c ≠ 0)
    (g₂_normalized : (quotientPeriodPair τ ell index).g₂ =
      12 * c ^ 2 * E₄ z)
    (g₃_normalized : (quotientPeriodPair τ ell index).g₃ =
      8 * c ^ 3 * E₆ z) :
    (SEAComplexWeierstrassCurve.quotientCurve τ ell index).IsElliptic :=
  SEAComplexWeierstrassCurve.quotientCurve_isElliptic_of_discriminant_ne_zero
    τ ell index
    (periodPair_discriminant_ne_zero_of_normalization
      (quotientPeriodPair τ ell index) z c hc g₂_normalized g₃_normalized)

end Cryptopals.SEAComplexModularDiscriminantBridge
