import SEAEtaPolynomialSeries
import SEAEtaJModular
import SEAEtaWeightZeroResidual
import Mathlib.Tactic

/-! Identify the source-extracted coefficient residual with the analytic
level-one trace minus its finite `j` polynomial. This is the last local
series bridge before applying global modular rigidity. -/
namespace Cryptopals.SEAEtaPolynomialIdentity

open SEAEtaAnalyticEvaluation SEAEtaAnalyticExpansion
open SEAEtaPolynomialSeries SEAEtaJUnit SEAEtaPhase
open ModularForm
open UpperHalfPlane hiding I
open scoped MatrixGroups ModularForm Manifold

theorem series_value_sub (a b : ℕ → ℂ) (x : ℂ)
    (ha : Summable fun n => ‖a n * x^n‖)
    (hb : Summable fun n => ‖b n * x^n‖) :
    seriesValue (fun n => a n-b n) x = seriesValue a x - seriesValue b x := by
  unfold seriesValue
  simp only [sub_mul]
  exact ha.of_norm.tsum_sub hb.of_norm

noncomputable def extractedJPolynomial (ell i : ℕ) (z : ℍ) : ℂ :=
  ∑ k ∈ Finset.range (sourceWeight ell i+1),
    sourceExtractedCoefficient ell i k *
      (SEAEtaJAnalytic.analyticJQuotient z)^(sourceWeight ell i-k)

noncomputable def sourceResidualFunction (ell i : ℕ) [NeZero ell] (z : ℍ) : ℂ :=
  SEAEtaTraceDescent.frickeTrace ell i z - extractedJPolynomial ell i z

theorem source_residual_series_eq_function_local (ell i : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (z : ℍ)
    (near : 2 * ‖q ((z : ℂ) / ell)‖ < 1) :
    seriesValue (sourceResidualCoefficient ell i) (q (z : ℂ)) =
      q (z : ℂ)^(sourceWeight ell i) * sourceResidualFunction ell i z := by
  let x : ℂ := q (z : ℂ)
  let w : ℕ := sourceWeight ell i
  let target := SEAEtaAnalyticFiniteRow.completeCoefficient ell i
  let coefficients := sourceExtractedCoefficient ell i
  let polynomial := SEAEtaJTriangular.normalizedPolynomialCell
    (jUnitCoefficient (R := ℂ)) coefficients w
  have positive : 0 < ell := Nat.pos_of_ne_zero (NeZero.ne ell)
  have inside : 2 * ‖x‖ < 1 :=
    SEAEtaAnalyticPowerSum.cusp_bound_descends (z : ℂ) ell positive near
  have targetSummable : Summable fun n => ‖target n * x^n‖ :=
    SEAEtaCuspGrowth.complete_coefficient_abs_summable_local
      (z : ℂ) ell i positive near
  have unitSummable : Summable fun n =>
      ‖jUnitCoefficient (R := ℂ) n * x^n‖ :=
    j_unit_abs_summable_local z inside
  have support : ∀ k, w < k → coefficients k = 0 := by
    intro k beyond
    exact SEAEtaJExtraction.extracted_future_zero _ _ w (w+1) k (by omega)
  have polynomialSummable : Summable fun n => ‖polynomial n * x^n‖ := by
    have h := finite_polynomial_abs_summable
      (jUnitCoefficient (R := ℂ)) coefficients w x unitSummable
    convert h using 1
    funext n
    rw [finite_polynomial_cell_eq_normalized _ _ w n support]
  have difference : seriesValue (sourceResidualCoefficient ell i) x =
      seriesValue target x - seriesValue polynomial x := by
    change seriesValue (fun n => target n-polynomial n) x = _
    exact series_value_sub target polynomial x targetSummable polynomialSummable
  have traceValue : seriesValue target x =
      x^w * SEAEtaTraceDescent.frickeTrace ell i z := by
    change seriesValue (SEAEtaAnalyticFiniteRow.completeCoefficient ell i)
      (q (z : ℂ)) = _
    rw [SEAEtaAnalyticFiniteRow.complete_coefficient_analytic_value_local
      (z : ℂ) ell i positive z.2 near]
    rw [← SEAEtaTraceDescent.proposed_coset_sum_eq_analytic ell i z,
      ← SEAEtaCosetTraceBridge.fricke_trace_eq_proposed ell i prime z]
    rfl
  have polynomialValue : seriesValue polynomial x =
      x^w * extractedJPolynomial ell i z := by
    change seriesValue
      (SEAEtaJTriangular.normalizedPolynomialCell
        (jUnitCoefficient (R := ℂ)) coefficients w) (q (z : ℂ)) = _
    simpa only [extractedJPolynomial, sourceExtractedCoefficient,
      coefficients, target, w, x] using
      (extracted_j_polynomial_series_value_local target w z inside)
  change seriesValue (sourceResidualCoefficient ell i) x =
    x^w * sourceResidualFunction ell i z
  rw [difference, traceValue, polynomialValue]
  unfold sourceResidualFunction
  ring

/-- Finite principal-part cancellation makes the analytic trace minus the
extracted `j` polynomial vanish at the level-one cusp. -/
theorem source_residual_zero_at_infinity (ell i : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) :
    UpperHalfPlane.IsZeroAtImInfty (sourceResidualFunction ell i) := by
  have positive : 0 < ell := Nat.pos_of_ne_zero (NeZero.ne ell)
  have decay := SEAEtaPolynomialSeries.source_extracted_residual_cusp_decay ell i
  have localIdentity : ∀ᶠ z : ℍ in UpperHalfPlane.atImInfty,
      seriesValue (sourceResidualCoefficient ell i) (q (z : ℂ)) /
        (q (z : ℂ))^(sourceWeight ell i) =
          sourceResidualFunction ell i z := by
    filter_upwards [SEAEtaCuspGrowth.eventually_near_cusp ell positive] with z near
    rw [source_residual_series_eq_function_local ell i prime z near]
    have qNonzero : q (z : ℂ) ≠ 0 :=
      SEAEtaAnalyticPowerSum.q_nonzero _
    simp [pow_ne_zero _ qNonzero]
  change Filter.Tendsto (sourceResidualFunction ell i)
    UpperHalfPlane.atImInfty (nhds (0 : ℂ))
  exact decay.congr' (by
    filter_upwards [localIdentity] with z hz
    exact hz)

theorem extracted_j_polynomial_invariant (ell i : ℕ)
    (A : SL(2, ℤ)) (z : ℍ) :
    extractedJPolynomial ell i (A • z) = extractedJPolynomial ell i z := by
  have jInvariant : SEAEtaJAnalytic.analyticJQuotient (A • z) =
      SEAEtaJAnalytic.analyticJQuotient z := by
    have h := congrFun (SEAEtaJModular.analytic_j_slash_zero A) z
    rw [ModularForm.SL_slash_def] at h
    simpa using h
  unfold extractedJPolynomial
  simp only [jInvariant]

theorem source_residual_invariant (ell i : ℕ) [NeZero ell]
    (A : SL(2, ℤ)) :
    (sourceResidualFunction ell i ∣[(0 : ℤ)] A) =
      sourceResidualFunction ell i := by
  funext z
  rw [ModularForm.SL_slash_def]
  simp only [neg_zero, zpow_zero, mul_one]
  unfold sourceResidualFunction
  rw [SEAEtaTraceDescent.fricke_trace_level_one ell i A z,
    extracted_j_polynomial_invariant ell i A z]

theorem extracted_j_polynomial_holomorphic (ell i : ℕ) :
    MDiff (extractedJPolynomial ell i) := by
  have asSum : extractedJPolynomial ell i =
      ∑ k ∈ Finset.range (sourceWeight ell i+1),
        (fun z : ℍ => sourceExtractedCoefficient ell i k *
          (SEAEtaJAnalytic.analyticJQuotient z)^(sourceWeight ell i-k)) := by
    funext z
    simp [extractedJPolynomial]
  rw [asSum]
  apply MDifferentiable.sum
  intro k _
  have h := SEAEtaJModular.analytic_j_holomorphic.pow
    (sourceWeight ell i-k)
  have pointwise :
      (sourceExtractedCoefficient ell i k •
        (SEAEtaJAnalytic.analyticJQuotient ^ (sourceWeight ell i-k))) =
        (fun z : ℍ => sourceExtractedCoefficient ell i k *
          (SEAEtaJAnalytic.analyticJQuotient z)^(sourceWeight ell i-k)) := by
    funext z
    simp [Pi.smul_apply, Pi.pow_apply, smul_eq_mul]
  rw [← pointwise]
  exact MDifferentiable.const_smul (sourceExtractedCoefficient ell i k) h

theorem source_residual_holomorphic (ell i : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) :
    MDiff (sourceResidualFunction ell i) := by
  change MDiff (fun z : ℍ =>
    SEAEtaTraceDescent.frickeTrace ell i z - extractedJPolynomial ell i z)
  exact (SEAEtaCosetTraceBridge.fricke_trace_holomorphic ell i prime).sub
    (extracted_j_polynomial_holomorphic ell i)

/-- The complete prime-level Newton trace equals the finite `j` polynomial
computed by the source's descending coefficient extraction. -/
theorem source_trace_eq_extracted_j_polynomial (ell i : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (z : ℍ) :
    SEAEtaTraceDescent.frickeTrace ell i z =
      extractedJPolynomial ell i z := by
  have zero := SEAEtaWeightZeroResidual.zero_of_invariant_holomorphic_cusp
    (sourceResidualFunction ell i)
    (source_residual_invariant ell i)
    (source_residual_holomorphic ell i prime)
    (source_residual_zero_at_infinity ell i prime)
  have atZ := congrFun zero z
  change sourceResidualFunction ell i z = 0 at atZ
  exact sub_eq_zero.mp atZ

end Cryptopals.SEAEtaPolynomialIdentity
