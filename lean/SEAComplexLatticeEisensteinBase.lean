import SEAComplexLatticeEisenstein
import SEAComplexPeriodPair
import Mathlib.NumberTheory.LSeries.HurwitzZetaValues
import Mathlib.Tactic

set_option autoImplicit false

/-! The standard period pair `(1, τ)` has precisely the normalized
weight-four and weight-six invariants required by the modular
discriminant bridge. -/
namespace Cryptopals.SEAComplexLatticeEisensteinBase

open SEAComplexLatticeEisenstein
open SEAComplexPeriodPair

theorem base_G_eq_two_zeta_mul_E (τ : UpperHalfPlane) (k : ℕ)
    (hk : 3 ≤ k) :
    (basePeriodPair τ).G k =
      2 * riemannZeta k * ModularForm.E hk τ :=
  G_eq_two_zeta_mul_E_of_standard_basis
    (basePeriodPair τ) τ k hk rfl rfl

theorem base_g₂_normalized (τ : UpperHalfPlane) :
    (basePeriodPair τ).g₂ =
      12 * ((Real.pi : ℂ) ^ 2 / 3) ^ 2 * ModularForm.E₄ τ := by
  rw [PeriodPair.g₂, base_G_eq_two_zeta_mul_E τ 4 (by decide)]
  change 60 * (2 * riemannZeta (4 : ℂ) * ModularForm.E₄ τ) = _
  rw [riemannZeta_four]
  ring

theorem riemannZeta_six : riemannZeta 6 = (Real.pi : ℂ) ^ 6 / 945 := by
  have value := riemannZeta_two_mul_nat (k := 3) (by decide)
  norm_num [show bernoulli 6 = 1 / 42 by decide +kernel] at value
  convert value using 1
  ring

theorem base_g₃_normalized (τ : UpperHalfPlane) :
    (basePeriodPair τ).g₃ =
      8 * ((Real.pi : ℂ) ^ 2 / 3) ^ 3 * ModularForm.E₆ τ := by
  rw [PeriodPair.g₃, base_G_eq_two_zeta_mul_E τ 6 (by decide)]
  change 140 * (2 * riemannZeta (6 : ℂ) * ModularForm.E₆ τ) = _
  rw [riemannZeta_six]
  ring

end Cryptopals.SEAComplexLatticeEisensteinBase
