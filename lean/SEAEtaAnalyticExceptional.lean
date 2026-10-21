import SEAEtaAnalyticTwists
import SEAEtaExceptionalScale

/-! The exceptional Fricke row is the reciprocal of the ordinary eta unit.
This file identifies the *manual* recursive reciprocal with a swapped Euler
quotient, then evaluates that exact coefficient stream near the cusp. -/
namespace Cryptopals.SEAEtaAnalyticExceptional

open Cryptopals.SEAEtaPhase Cryptopals.SEAEtaPowerStreams
open Cryptopals.SEAEtaFormalLaurent Cryptopals.SEAEtaFormalUnit
open Cryptopals.SEAEtaHostRow Cryptopals.SEAEtaAnalyticEvaluation
open Cryptopals.SEAEtaAnalyticExpansion

noncomputable def inverseEuler (n : ℕ) : ℂ :=
  inverseUnitCoefficient (etaCoefficients (R := ℂ)) n

noncomputable def swappedQuotient (ell : ℕ) : PowerSeries ℂ :=
  substitutedSeries (R := ℂ) ell * formalPower inverseEuler

theorem euler_inverse_formal :
    (PowerSeries.pentagonalSeries ℂ) * formalPower inverseEuler = 1 := by
  ext n
  have formalEta : formalPower (etaCoefficients (R := ℂ)) =
      PowerSeries.pentagonalSeries ℂ := by
    ext k
    simp [formalPower, etaCoefficients]
  rw [← formalEta, power_product_coefficient]
  change convolutionCoefficient (etaCoefficients (R := ℂ))
    (inverseUnitCoefficient (etaCoefficients (R := ℂ))) n = _
  rw [inverse_unit_convolution_right _ (eta_constant (R := ℂ))]
  cases n <;> simp

theorem quotient_swapped_product (ell : ℕ) (positive : 0 < ell) :
    formalQuotient (R := ℂ) ell * swappedQuotient ell = 1 := by
  rw [swappedQuotient, ← mul_assoc,
    formal_quotient_product (R := ℂ) ell positive,
    euler_inverse_formal]

/-- The host's recursive reciprocal is exactly the formal swapped Euler
quotient, raised to the same `2*s` power. This is an identity of complete
power series, not merely of a finite retained prefix. -/
theorem manual_reciprocal_eq_swapped_power (ell s : ℕ) (positive : 0 < ell) :
    formalPower (inverseUnitCoefficient (exactUnit (F := ℂ) ell s)) =
      (swappedQuotient ell) ^ (2*s) := by
  let A := (formalQuotient (R := ℂ) ell) ^ (2*s)
  let B := (swappedQuotient ell) ^ (2*s)
  let C := formalPower (inverseUnitCoefficient (exactUnit (F := ℂ) ell s))
  have hAC : A * C = 1 := by
    simpa [A, C] using exact_unit_reciprocal (F := ℂ) ell s 1 positive
  have hAB : A * B = 1 := by
    simpa [A, B, ← mul_pow] using
      congrArg (fun value : PowerSeries ℂ => value ^ (2*s))
        (quotient_swapped_product ell positive)
  calc
    C = C * (A * B) := by rw [hAB, mul_one]
    _ = (A * C) * B := by ring
    _ = B := by rw [hAC, one_mul]

theorem inverse_euler_abs_summable_local (x : ℂ)
    (inside : 2 * ‖x‖ < 1) :
    Summable fun n : ℕ => ‖inverseEuler n * x^n‖ := by
  exact inverse_unit_abs_summable_local _ x euler_coeff_norm_le_one inside

theorem inverse_euler_value_local (x : ℂ)
    (inside : 2 * ‖x‖ < 1) :
    seriesValue inverseEuler x = (eulerFunction x)⁻¹ := by
  have small : ‖x‖ < 1 := by linarith [norm_nonneg x]
  exact inverse_unit_value _ x (eta_constant (R := ℂ))
    (euler_coeff_abs_summable x small)
    (inverse_euler_abs_summable_local x inside)

theorem swapped_quotient_coefficient (ell n : ℕ) :
    PowerSeries.coeff n (swappedQuotient ell) =
      convolutionCoefficient
        (substitutedCoefficients (R := ℂ) ell) inverseEuler n := by
  have formalSubstituted :
      formalPower (substitutedCoefficients (R := ℂ) ell) =
        substitutedSeries (R := ℂ) ell := by
    ext k
    simp [formalPower, substitutedCoefficients]
  rw [swappedQuotient, ← formalSubstituted,
    power_product_coefficient]

theorem swapped_quotient_abs_summable_local (ell : ℕ)
    (positive : 0 < ell) (x : ℂ) (inside : 2 * ‖x‖ < 1) :
    Summable fun n : ℕ =>
      ‖PowerSeries.coeff n (swappedQuotient ell) * x^n‖ := by
  have sum := convolution_abs_summable
    (substitutedCoefficients (R := ℂ) ell) inverseEuler x
    (substituted_abs_summable_local ell positive x inside)
    (inverse_euler_abs_summable_local x inside)
  convert sum using 1
  funext n
  exact congrArg (fun value : ℂ => ‖value * x^n‖)
    (swapped_quotient_coefficient ell n)

/-- The swapped formal quotient is the analytic reciprocal Euler ratio on
the same explicit cusp disk as the ordinary source quotient. -/
theorem swapped_quotient_value_local (ell : ℕ)
    (positive : 0 < ell) (x : ℂ) (inside : 2 * ‖x‖ < 1) :
    seriesValue (fun n => PowerSeries.coeff n (swappedQuotient ell)) x =
      eulerFunction (x^ell) / eulerFunction x := by
  simp_rw [swapped_quotient_coefficient]
  rw [series_value_convolution _ _ x
    (substituted_abs_summable_local ell positive x inside)
    (inverse_euler_abs_summable_local x inside),
    substituted_value_euler ell positive x,
    inverse_euler_value_local x inside]
  rfl

theorem manual_reciprocal_as_power_stream (ell s n : ℕ)
    (positive : 0 < ell) :
    inverseUnitCoefficient (exactUnit (F := ℂ) ell s) n =
      powerStream (fun k => PowerSeries.coeff k (swappedQuotient ell))
        (2*s) n := by
  have h := congrArg (PowerSeries.coeff n)
    (manual_reciprocal_eq_swapped_power ell s positive)
  simp only [formalPower, PowerSeries.coeff_mk] at h
  rw [power_stream_coefficient]
  have formal : formalPower
      (fun k => PowerSeries.coeff k (swappedQuotient ell)) =
      swappedQuotient ell := by
    ext k
    simp [formalPower]
  rw [formal]
  exact h

theorem manual_reciprocal_abs_summable_local (ell s : ℕ)
    (positive : 0 < ell) (x : ℂ) (inside : 2 * ‖x‖ < 1) :
    Summable fun n : ℕ =>
      ‖inverseUnitCoefficient (exactUnit (F := ℂ) ell s) n * x^n‖ := by
  have same : (fun n => inverseUnitCoefficient (exactUnit (F := ℂ) ell s) n) =
      fun n => powerStream
        (fun k => PowerSeries.coeff k (swappedQuotient ell)) (2*s) n := by
    funext n
    exact manual_reciprocal_as_power_stream ell s n positive
  simp only [same]
  exact
    power_stream_abs_summable
      (fun n => PowerSeries.coeff n (swappedQuotient ell)) x
      (swapped_quotient_abs_summable_local ell positive x inside) (2*s)

/-- The *actual source reciprocal recurrence*, not an assumed analytic
inverse, sums to the reciprocal eta-unit Euler ratio near the cusp. -/
theorem manual_reciprocal_value_local (ell s : ℕ)
    (positive : 0 < ell) (x : ℂ) (inside : 2 * ‖x‖ < 1) :
    seriesValue (inverseUnitCoefficient (exactUnit (F := ℂ) ell s)) x =
      (eulerFunction (x^ell) / eulerFunction x)^(2*s) := by
  have same : (fun n => inverseUnitCoefficient (exactUnit (F := ℂ) ell s) n) =
      fun n => powerStream
        (fun k => PowerSeries.coeff k (swappedQuotient ell)) (2*s) n := by
    funext n
    exact manual_reciprocal_as_power_stream ell s n positive
  have valueSame := congrArg (fun f : ℕ → ℂ => seriesValue f x) same
  rw [valueSame]
  rw [series_value_power_stream _ x
    (swapped_quotient_abs_summable_local ell positive x inside) (2*s),
    swapped_quotient_value_local ell positive x inside]

theorem manual_reciprocal_power_value_local (ell s i : ℕ)
    (positive : 0 < ell) (x : ℂ) (inside : 2 * ‖x‖ < 1) :
    seriesValue (powerStream
      (inverseUnitCoefficient (exactUnit (F := ℂ) ell s)) i) x =
      (eulerFunction (x^ell) / eulerFunction x)^(2*s*i) := by
  rw [series_value_power_stream _ x
    (manual_reciprocal_abs_summable_local ell s positive x inside) i,
    manual_reciprocal_value_local ell s positive x inside]
  exact (pow_mul (eulerFunction (x^ell) / eulerFunction x) (2*s) i).symm

/-- The exact scalar computed by the finite source routine, multiplied by
the complete manual reciprocal series and its positive Laurent shift, is
the analytic Fricke conjugate at every Newton power. -/
theorem exceptional_source_power_matches_eta_local (z : ℂ) (ell i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖q z‖ < 1) :
    SEAEtaExceptionalScale.sourceScale (F := ℂ) ell
        (Cryptopals.SEAEtaParameters.sourceS ell) i *
      seriesValue (powerStream
        (inverseUnitCoefficient
          (exactUnit (F := ℂ) ell
            (Cryptopals.SEAEtaParameters.sourceS ell))) i) (q z) *
      (q z) ^ (i * Cryptopals.SEAEtaParameters.sourceV ell) =
    (Cryptopals.SEAEtaFricke.analyticEtaQuotient
      (-1 / ((ell : ℂ) * z)) ell
      (Cryptopals.SEAEtaParameters.sourceS ell))^i := by
  let s := Cryptopals.SEAEtaParameters.sourceS ell
  let v := Cryptopals.SEAEtaParameters.sourceV ell
  let a := eulerFunction (q z)
  let b := eulerFunction ((q z)^ell)
  let t := Cryptopals.SEAEtaFricke.analyticEtaQuotient
    (-1 / ((ell : ℂ) * z)) ell s
  have scaled := Cryptopals.SEAEtaFricke.scaled_upper z ell positive upper
  have aNonzero : a ≠ 0 := euler_at_q_ne_zero z upper
  have bNonzero : b ≠ 0 := by
    simpa only [Cryptopals.SEAEtaAnalyticExpansion.q_scaled] using
      (euler_at_q_ne_zero ((ell : ℂ)*z) scaled)
  have ratio : (a / b) * (b / a) = 1 := by
    field_simp [aNonzero, bNonzero]
  have analytic := Cryptopals.SEAEtaAnalyticConjugates.analytic_exceptional_power
    z ell i positive upper
  change t^i * (a/b)^(2*s*i) = (ell : ℂ)^(s*i) * (q z)^(v*i) at analytic
  rw [SEAEtaExceptionalScale.source_scale_value,
    manual_reciprocal_power_value_local ell s i positive (q z) nearCusp]
  change (ell : ℂ)^(s*i) * (b/a)^(2*s*i) * (q z)^(i*v) = t^i
  calc
    _ = ((ell : ℂ)^(s*i) * (q z)^(v*i)) * (b/a)^(2*s*i) := by
      rw [mul_comm i v]
      ring
    _ = (t^i * (a/b)^(2*s*i)) * (b/a)^(2*s*i) := by rw [analytic]
    _ = t^i * ((a/b) * (b/a))^(2*s*i) := by rw [mul_pow]; ring
    _ = t^i := by rw [ratio, one_pow, mul_one]

theorem exceptional_laurent_coefficient (weight n : ℕ)
    (scale : ℂ) (reciprocal : ℕ → ℂ) :
    (Cryptopals.SEAEtaConjugates.exceptionalConjugate
      weight scale reciprocal).coeff ((n : ℤ) + (weight : ℤ)) =
        scale * reciprocal n := by
  rw [Cryptopals.SEAEtaConjugates.exceptional_conjugate_coefficient]
  have notBelow : ¬(n : ℤ) + (weight : ℤ) < (weight : ℤ) := by omega
  simp [notBelow]

/-- The literal Laurent coefficients produced by the exceptional host row
sum to the analytic Fricke conjugate after restoring the positive `i*v`
shift. The finite host prefix supplies these same retained coefficients. -/
theorem formal_exceptional_laurent_value_local (z : ℂ) (ell i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖q z‖ < 1) :
    let s := Cryptopals.SEAEtaParameters.sourceS ell
    let weight := i * Cryptopals.SEAEtaParameters.sourceV ell
    let reciprocal := powerStream
      (inverseUnitCoefficient (exactUnit (F := ℂ) ell s)) i
    seriesValue (fun n =>
      (Cryptopals.SEAEtaConjugates.exceptionalConjugate weight
        (SEAEtaExceptionalScale.sourceScale (F := ℂ) ell s i)
        reciprocal).coeff ((n : ℤ) + (weight : ℤ))) (q z) *
        (q z)^weight =
      (Cryptopals.SEAEtaFricke.analyticEtaQuotient
        (-1 / ((ell : ℂ) * z)) ell s)^i := by
  dsimp
  have coefficient (n : ℕ) := exceptional_laurent_coefficient
    (i * Cryptopals.SEAEtaParameters.sourceV ell) n
    (SEAEtaExceptionalScale.sourceScale (F := ℂ) ell
      (Cryptopals.SEAEtaParameters.sourceS ell) i)
    (powerStream
      (inverseUnitCoefficient (exactUnit (F := ℂ) ell
        (Cryptopals.SEAEtaParameters.sourceS ell))) i)
  simp only [Nat.cast_mul] at coefficient
  simp_rw [coefficient]
  have scaleSeries (c : ℂ) (f : ℕ → ℂ) (x : ℂ) :
      seriesValue (fun n => c * f n) x = c * seriesValue f x := by
    simp only [seriesValue, mul_assoc, tsum_mul_left]
  rw [scaleSeries]
  exact exceptional_source_power_matches_eta_local z ell i
    positive upper nearCusp

end Cryptopals.SEAEtaAnalyticExceptional
