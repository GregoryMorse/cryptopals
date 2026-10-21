import SEAEtaTranslation
import SEAEtaFormalUnit
import Mathlib.Combinatorics.Enumerative.Pentagonal.EulerFunction

/-! The analytic Dedekind eta product has exactly the pentagonal coefficients
used by the SEA source generator. This identifies the ordinary q-expansion
before any claim about modular-polynomial fibers or isogenies. -/

namespace Cryptopals.SEAEtaAnalyticExpansion

open Complex ModularForm UpperHalfPlane

noncomputable def q (z : ℂ) : ℂ := Function.Periodic.qParam 1 z

theorem q_norm_lt_one (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    ‖q z‖ < 1 := by
  exact Function.Periodic.norm_qParam_lt_one (by norm_num) upper

theorem q_scaled (z : ℂ) (ell : ℕ) :
    q ((ell : ℂ) * z) = (q z)^ell := by
  simp only [q, Function.Periodic.qParam]
  rw [← Complex.exp_nat_mul]
  congr 1
  ring

/-- Mathlib's analytic eta product is the very Euler series whose integer
coefficients the source generator constructs. -/
theorem eta_euler (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    ModularForm.eta z =
      Function.Periodic.qParam 24 z * eulerFunction (q z) := by
  rw [ModularForm.eta, eulerFunction_eq_tprod (q_norm_lt_one z upper)]
  rfl

theorem eta_pentagonal_tsum (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    ModularForm.eta z = Function.Periodic.qParam 24 z *
      ∑' n : ℕ, (PowerSeries.pentagonalSeries ℂ).coeff n * (q z)^n := by
  rw [eta_euler z upper]
  rfl

theorem euler_at_q_ne_zero (z : ℂ) (upper : z ∈ upperHalfPlaneSet) :
    eulerFunction (q z) ≠ 0 := by
  have etaNonzero := ModularForm.eta_ne_zero upper
  rw [eta_euler z upper] at etaNonzero
  exact (mul_ne_zero_iff.mp etaNonzero).2

/-- The analytic source quotient is a quotient of two convergent Euler
series, with the exact `ell` substitution in the denominator. -/
theorem analytic_quotient_euler (z : ℂ) (ell s : ℕ)
    (positive : 0 < ell) (upper : z ∈ upperHalfPlaneSet) :
    SEAEtaFricke.analyticEtaQuotient z ell s =
      ((Function.Periodic.qParam 24 z * eulerFunction (q z)) /
        (Function.Periodic.qParam 24 ((ell : ℂ) * z) *
          eulerFunction ((q z)^ell)))^(2*s) := by
  have upperScaled := SEAEtaFricke.scaled_upper z ell positive upper
  rw [SEAEtaFricke.analyticEtaQuotient,
    eta_euler z upper, eta_euler _ upperScaled, q_scaled]

end Cryptopals.SEAEtaAnalyticExpansion
