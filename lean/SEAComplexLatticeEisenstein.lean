import Mathlib.Analysis.SpecialFunctions.Elliptic.Weierstrass
import Mathlib.NumberTheory.ModularForms.EisensteinSeries.QExpansion
import Mathlib.Tactic

set_option autoImplicit false

/-! Reindex a Weierstrass lattice Eisenstein sum by the integer-pair sum
used in Mathlib's modular Eisenstein series. This is the concrete bridge
between the two libraries for a period basis `(1, τ)`. -/
namespace Cryptopals.SEAComplexLatticeEisenstein

open EisensteinSeries

noncomputable def integerPairEquiv (L : PeriodPair) :
    (Fin 2 → ℤ) ≃ L.lattice :=
  ((finTwoArrowEquiv ℤ).trans (Equiv.prodComm ℤ ℤ)).trans
    L.latticeEquivProd.symm.toEquiv

theorem integerPairEquiv_coe (L : PeriodPair) (v : Fin 2 → ℤ) :
    ((integerPairEquiv L v : L.lattice) : ℂ) =
      (v 1 : ℂ) * L.ω₁ + (v 0 : ℂ) * L.ω₂ := by
  change (L.latticeEquivProd.symm (v 1, v 0)).1 = _
  exact L.latticeEquiv_symm_apply (v 1, v 0)

theorem G_eq_integer_sum_of_standard_basis (L : PeriodPair)
    (τ : UpperHalfPlane) (k : ℕ)
    (first : L.ω₁ = 1) (second : L.ω₂ = τ) :
    L.G k = ∑' v : Fin 2 → ℤ, eisSummand (k : ℤ) v τ := by
  rw [PeriodPair.G, ← (integerPairEquiv L).tsum_eq]
  apply tsum_congr
  intro v
  simp [eisSummand, integerPairEquiv_coe, first, second,
    zpow_neg, zpow_natCast, add_comm, mul_comm]

/-- The actual lattice sum, including all nonprimitive integer pairs, is
twice the Riemann zeta factor times Mathlib's normalized modular form. -/
theorem G_eq_two_zeta_mul_E_of_standard_basis (L : PeriodPair)
    (τ : UpperHalfPlane) (k : ℕ) (hk : 3 ≤ k)
    (first : L.ω₁ = 1) (second : L.ω₂ = τ) :
    L.G k = 2 * riemannZeta k * ModularForm.E hk τ := by
  rw [G_eq_integer_sum_of_standard_basis L τ k first second,
    tsum_eisSummand_eq_riemannZeta_mul_eisensteinSeries hk]
  change riemannZeta k * eisensteinSeries (N := 1) 0 k τ =
    2 * riemannZeta k *
      ((1 / 2 : ℂ) • eisensteinSeriesSIF (N := 1) 0 k τ)
  rw [eisensteinSeriesSIF_apply]
  simp only [smul_eq_mul]
  ring

end Cryptopals.SEAComplexLatticeEisenstein
