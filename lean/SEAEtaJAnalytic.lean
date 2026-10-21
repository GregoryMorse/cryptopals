import SEAEtaE4Modular
import SEAEtaAnalyticExceptional

/-! Relate the formal `j` denominator to the analytic Euler reciprocal.
The local evaluation and global modular descent are separate subsequent steps. -/

namespace Cryptopals.SEAEtaJAnalytic

open Cryptopals.SEAEtaFormalUnit Cryptopals.SEAEtaFormalLaurent
open Cryptopals.SEAEtaPowerStreams Cryptopals.SEAEtaJUnit
open Cryptopals.SEAEtaAnalyticExceptional
open Cryptopals.SEAEtaAnalyticEvaluation
open Cryptopals.SEAEtaPhase
open Cryptopals.SEAEtaE4Modular
open Cryptopals.SEAEtaAnalyticExpansion
open UpperHalfPlane hiding I
open scoped ArithmeticFunction.sigma

theorem eta24_manual_inverse_eq_euler_inverse_power :
    formalPower (inverseUnitCoefficient
      (powerStream (etaCoefficients (R := ℂ)) 24)) =
    (formalPower inverseEuler)^24 := by
  let etaSeries : PowerSeries ℂ := PowerSeries.pentagonalSeries ℂ
  let manualInverse : PowerSeries ℂ :=
    formalPower (inverseUnitCoefficient
      (powerStream (etaCoefficients (R := ℂ)) 24))
  let eulerInverse : PowerSeries ℂ := (formalPower inverseEuler)^24
  have etaFormal : formalPower (etaCoefficients (R := ℂ)) = etaSeries := by
    ext n
    simp [formalPower, etaCoefficients, etaSeries]
  have manualProduct : etaSeries^24 * manualInverse = 1 := by
    simpa only [etaSeries, manualInverse, ← etaFormal,
      ← power_stream_formal] using
      (eta24_inverse (R := ℂ))
  have eulerProduct : etaSeries^24 * eulerInverse = 1 := by
    have product := congrArg (fun series : PowerSeries ℂ => series^24)
      euler_inverse_formal
    rw [one_pow] at product
    simpa only [etaSeries, eulerInverse, ← mul_pow] using
      product
  calc
    manualInverse = manualInverse * (etaSeries^24 * eulerInverse) := by
      rw [eulerProduct, mul_one]
    _ = (etaSeries^24 * manualInverse) * eulerInverse := by ring
    _ = eulerInverse := by rw [manualProduct, one_mul]

theorem j_formal_as_e4_euler_inverse :
    jUnitFormal (R := ℂ) =
      (formalPower (e4Coefficient (R := ℂ)))^3 *
        (formalPower inverseEuler)^24 := by
  rw [jUnitFormal, eta24_manual_inverse_eq_euler_inverse_power]

theorem eta24_manual_inverse_value_local (x : ℂ)
    (inside : 2 * ‖x‖ < 1) :
    seriesValue
      (fun n => PowerSeries.coeff n
        (formalPower (inverseUnitCoefficient
          (powerStream (etaCoefficients (R := ℂ)) 24)))) x =
      ((eulerFunction x)⁻¹)^24 := by
  rw [eta24_manual_inverse_eq_euler_inverse_power]
  have coefficient (n : Nat) :
      PowerSeries.coeff n ((formalPower inverseEuler)^24) =
        powerStream inverseEuler 24 n := by
    exact (power_stream_coefficient inverseEuler 24 n).symm
  simp_rw [coefficient]
  rw [series_value_power_stream inverseEuler x
    (inverse_euler_abs_summable_local x inside) 24,
    inverse_euler_value_local x inside]

theorem eta24_manual_inverse_abs_summable_local (x : ℂ)
    (inside : 2 * ‖x‖ < 1) :
    Summable fun n : Nat => ‖PowerSeries.coeff n
      (formalPower (inverseUnitCoefficient
        (powerStream (etaCoefficients (R := ℂ)) 24))) * x^n‖ := by
  rw [eta24_manual_inverse_eq_euler_inverse_power]
  have coefficient (n : Nat) :
      PowerSeries.coeff n ((formalPower inverseEuler)^24) =
        powerStream inverseEuler 24 n := by
    exact (power_stream_coefficient inverseEuler 24 n).symm
  simp_rw [coefficient]
  exact power_stream_abs_summable inverseEuler x
    (inverse_euler_abs_summable_local x inside) 24

theorem e4_abs_summable_local (x : ℂ) (inside : ‖x‖ < 1) :
    Summable fun n : Nat => ‖e4Coefficient (R := ℂ) n * x^n‖ := by
  have major : Summable fun n : Nat => ‖(n : ℂ)^4 * x^n‖ :=
    summable_norm_pow_mul_geometric_of_norm_lt_one 4 inside
  have shifted : Summable fun n : Nat =>
      (240 : ℝ) * ‖((n+1 : Nat) : ℂ)^4 * x^(n+1)‖ := by
    exact ((summable_nat_add_iff 1).mpr major).mul_left 240
  have tail : Summable fun n : Nat =>
      ‖e4Coefficient (R := ℂ) (n+1) * x^(n+1)‖ := by
    apply Summable.of_norm_bounded shifted
    intro n
    have coefficient : e4Coefficient (R := ℂ) (n+1) =
        (240 : ℂ) * (ArithmeticFunction.sigma 3 (n+1) : ℂ) := by
      simp [Cryptopals.SEAEtaE4Modular.source_e4_eq_sigma]
    rw [Real.norm_eq_abs, abs_norm, coefficient]
    calc
      ‖(240 : ℂ) * (ArithmeticFunction.sigma 3 (n+1) : ℂ) * x^(n+1)‖ =
          (240 : ℝ) * (ArithmeticFunction.sigma 3 (n+1) : ℝ) *
            ‖x‖^(n+1) := by simp [norm_pow]
      _ ≤ (240 : ℝ) * (((n+1 : Nat) : ℝ)^4) * ‖x‖^(n+1) := by
        gcongr
        exact_mod_cast ArithmeticFunction.sigma_le_pow_succ 3 (n+1)
      _ = (240 : ℝ) * ‖(((n+1 : Nat) : ℂ)^4) * x^(n+1)‖ := by
        have normNumber : ‖(((n+1 : Nat) : ℂ))‖ =
            ((n+1 : Nat) : ℝ) := Complex.norm_natCast (n+1)
        rw [norm_mul, norm_pow, norm_pow, normNumber]
        ring
  exact (summable_nat_add_iff 1).mp tail

theorem j_unit_series_value_local (z : ℍ)
    (inside : 2 * ‖Function.Periodic.qParam 1 (z : ℂ)‖ < 1) :
    seriesValue (jUnitCoefficient (R := ℂ))
        (Function.Periodic.qParam 1 (z : ℂ)) =
      (ModularForm.E (by norm_num : 3 ≤ 4) z)^3 /
        (eulerFunction (Function.Periodic.qParam 1 (z : ℂ)))^24 := by
  let x : ℂ := Function.Periodic.qParam 1 (z : ℂ)
  have small : ‖x‖ < 1 := by
    dsimp [x] at inside ⊢
    linarith [norm_nonneg x]
  have e4Power := series_value_power_stream
    (e4Coefficient (R := ℂ)) x (e4_abs_summable_local x small) 3
  have inverseValue :
      seriesValue
        (inverseUnitCoefficient
          (powerStream (etaCoefficients (R := ℂ)) 24)) x =
        ((eulerFunction x)⁻¹)^24 := by
    simpa [formalPower] using eta24_manual_inverse_value_local x inside
  have inverseSummable : Summable fun n : Nat =>
      ‖inverseUnitCoefficient
        (powerStream (etaCoefficients (R := ℂ)) 24) n * x^n‖ := by
    simpa [formalPower] using eta24_manual_inverse_abs_summable_local x inside
  change seriesValue
      (convolutionCoefficient
        (powerStream (e4Coefficient (R := ℂ)) 3)
        (inverseUnitCoefficient
          (powerStream (etaCoefficients (R := ℂ)) 24))) x = _
  rw [series_value_convolution _ _ x
    (power_stream_abs_summable (e4Coefficient (R := ℂ)) x
      (e4_abs_summable_local x small) 3)
    inverseSummable]
  rw [e4Power, inverseValue]
  have e4Value : seriesValue (e4Coefficient (R := ℂ)) x =
      (ModularForm.E (by norm_num : 3 ≤ 4)) z := by
    simpa [x, seriesValue] using source_e4_series_value z
  rw [e4Value]
  change (ModularForm.E (by norm_num : 3 ≤ 4) z)^3 *
      ((eulerFunction x)⁻¹)^24 =
    (ModularForm.E (by norm_num : 3 ≤ 4) z)^3 /
      (eulerFunction x)^24
  simp [div_eq_mul_inv, inv_pow]

noncomputable def analyticJQuotient (z : ℍ) : ℂ :=
  (ModularForm.E (by norm_num : 3 ≤ 4) z)^3 /
    (ModularForm.eta (z : ℂ))^24

theorem q24_pow24_eq_q (z : ℂ) :
    (Function.Periodic.qParam 24 z)^24 = q z := by
  simp only [q, Function.Periodic.qParam]
  rw [← Complex.exp_nat_mul]
  congr 1
  norm_num
  ring

/-- The complete source `j`-unit series is locally `q` times the analytic
E4-cubed over eta-to-the-24th quotient. Global modular descent is separate. -/
theorem j_unit_matches_analytic_quotient_local (z : ℍ)
    (inside : 2 * ‖q (z : ℂ)‖ < 1) :
    seriesValue (jUnitCoefficient (R := ℂ)) (q (z : ℂ)) =
      q (z : ℂ) * analyticJQuotient z := by
  rw [analyticJQuotient,
    eta_euler (z : ℂ) z.2, mul_pow,
    q24_pow24_eq_q]
  have qNonzero : q (z : ℂ) ≠ 0 := by
    simp [q, Function.Periodic.qParam]
  have eulerNonzero := euler_at_q_ne_zero (z : ℂ) z.2
  change seriesValue (jUnitCoefficient (R := ℂ))
    (Function.Periodic.qParam 1 (z : ℂ)) = _
  rw [j_unit_series_value_local z (by simpa [q] using inside)]
  simp only [q] at qNonzero eulerNonzero ⊢
  field_simp [qNonzero, eulerNonzero]

end Cryptopals.SEAEtaJAnalytic
