import SEAEtaIntegralTrace59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Coefficient uniqueness along the cusp turns the proved analytic trace
identity into an identity of the entire source series.  Finite-cell
identities can then descend through the integers to arbitrary rings. -/
namespace Cryptopals.SEAEtaTraceSeriesIdentity59

open SEAEtaAnalyticEvaluation SEAEtaPolynomialSeries
open SEAEtaJTriangular SEAEtaIntegralTrace59 SEAEtaFiniteGeneratorBridge
open SEAEtaJUnit SEAEtaJExtraction SEAEtaCoefficientNaturality59

/-- An absolutely convergent power series vanishing along nonzero points
tending to zero has every coefficient zero.  The proof successively
divides out its already-vanishing prefix, without a quantitative sampling
assumption or a finite check in place of coefficient uniqueness. -/
theorem coefficients_zero_of_vanishing_along
    {A : Type*} (l : Filter A) [l.NeBot] (x : A → ℂ)
    (a : ℕ → ℂ) (x₀ : ℂ) (nonzero : x₀ ≠ 0)
    (summable : Summable fun n => ‖a n * x₀ ^ n‖)
    (approaches : Filter.Tendsto x l (nhds (0 : ℂ)))
    (points : ∀ᶠ z in l, x z ≠ 0)
    (vanishes : ∀ᶠ z in l, seriesValue a (x z) = 0) :
    ∀ n, a n = 0 := by
  intro n
  induction n using Nat.strong_induction_on with
  | h n earlier =>
    let tail : ℕ → ℂ := fun k => a (k+n)
    have tailContinuous : ContinuousAt (fun y => seriesValue tail y) 0 :=
      SEAEtaCuspGrowth.series_value_continuous_at_zero tail x₀ nonzero
        (SEAEtaResidualSeries.norm_summable_shift a n x₀ nonzero summable)
    have constant : seriesValue tail 0 = a n := by
      unfold seriesValue
      rw [tsum_eq_single 0]
      · simp [tail]
      · intro k hk
        simp [zero_pow hk]
    have tailLimit := tailContinuous.tendsto.comp approaches
    rw [constant] at tailLimit
    have small : ∀ᶠ z in l, ‖x z‖ < ‖x₀‖ := by
      have radius : {y : ℂ | ‖y‖ < ‖x₀‖} ∈ nhds (0 : ℂ) := by
        simpa only [Metric.ball, dist_zero_right] using
          (Metric.ball_mem_nhds (0 : ℂ) (norm_pos_iff.mpr nonzero))
      exact approaches.eventually radius
    have tailZero : ∀ᶠ z in l, seriesValue tail (x z) = 0 := by
      filter_upwards [small, points, vanishes] with z hz hn hv
      have hs := (SEAEtaResidualSeries.norm_summable_of_smaller_radius
        a x₀ (x z) summable hz.le).of_norm
      have shifted := SEAEtaResidualSeries.series_value_shift_of_prefix_zero
        a n (x z) hs earlier
      rw [hv] at shifted
      exact (mul_eq_zero.mp shifted.symm).resolve_left (pow_ne_zero _ hn)
    exact tendsto_nhds_unique tailLimit (tendsto_const_nhds.congr'
      (by filter_upwards [tailZero] with z hz; exact hz.symm))

theorem source_residual_abs_summable_local (ell i : ℕ) (z : UpperHalfPlane)
    (positive : 0 < ell)
    (near : 2 * ‖SEAEtaAnalyticExpansion.q ((z : ℂ) / ell)‖ < 1) :
    Summable fun n => ‖sourceResidualCoefficient ell i n *
      SEAEtaAnalyticExpansion.q (z : ℂ) ^ n‖ := by
  let x := SEAEtaAnalyticExpansion.q (z : ℂ)
  let w := sourceWeight ell i
  let coefficients := sourceExtractedCoefficient ell i
  have ha := SEAEtaCuspGrowth.complete_coefficient_abs_summable_local
    (z : ℂ) ell i positive near
  have unitSummable := j_unit_abs_summable_local z
    (SEAEtaAnalyticPowerSum.cusp_bound_descends (z : ℂ) ell positive near)
  have support : ∀ k, w < k → coefficients k = 0 := by
    intro k beyond
    exact extracted_future_zero _ _ w (w+1) k (by omega)
  have hb : Summable fun n =>
      ‖normalizedPolynomialCell (jUnitCoefficient (R := ℂ)) coefficients w n * x^n‖ := by
    have h := finite_polynomial_abs_summable _ coefficients w x unitSummable
    convert h using 1
    funext n
    rw [finite_polynomial_cell_eq_normalized _ _ w n support]
  apply Summable.of_nonneg_of_le (fun _ => norm_nonneg _)
    (fun n => ?_) (ha.add hb)
  change ‖(_ - _) * x^n‖ ≤ _
  rw [sub_mul]
  exact norm_sub_le _ _

/-- Global modular rigidity identifies all coefficients, including those
beyond the finite principal part used to construct the polynomial. -/
theorem complete_trace_series_eq_normalized (ell i : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (n : ℕ) :
    SEAEtaAnalyticFiniteRow.completeCoefficient ell i n =
      normalizedPolynomialCell (jUnitCoefficient (R := ℂ))
        (sourceExtractedCoefficient ell i) (sourceWeight ell i) n := by
  have positive := NeZero.pos ell
  obtain ⟨z₀, near₀⟩ := (SEAEtaCuspGrowth.eventually_near_cusp ell positive).exists
  have qLimit : Filter.Tendsto
      (fun z : UpperHalfPlane => SEAEtaAnalyticExpansion.q (z : ℂ))
      UpperHalfPlane.atImInfty (nhds (0 : ℂ)) := by
    simpa only [SEAEtaAnalyticExpansion.q] using
      UpperHalfPlane.qParam_tendsto_atImInfty (show (0 : ℝ) < 1 by norm_num)
  have vanishes : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      seriesValue (sourceResidualCoefficient ell i)
        (SEAEtaAnalyticExpansion.q (z : ℂ)) = 0 := by
    filter_upwards [SEAEtaCuspGrowth.eventually_near_cusp ell positive] with z hz
    rw [SEAEtaPolynomialIdentity.source_residual_series_eq_function_local
      ell i prime z hz]
    simp only [SEAEtaPolynomialIdentity.sourceResidualFunction,
      SEAEtaPolynomialIdentity.source_trace_eq_extracted_j_polynomial ell i prime z,
      sub_self, mul_zero]
  have zero := coefficients_zero_of_vanishing_along UpperHalfPlane.atImInfty
    (fun z : UpperHalfPlane => SEAEtaAnalyticExpansion.q (z : ℂ))
    (sourceResidualCoefficient ell i) (SEAEtaAnalyticExpansion.q (z₀ : ℂ))
    (SEAEtaAnalyticPowerSum.q_nonzero _)
    (source_residual_abs_summable_local ell i z₀ positive near₀) qLimit
    (Filter.Eventually.of_forall (fun z => SEAEtaAnalyticPowerSum.q_nonzero (z : ℂ)))
    vanishes n
  exact sub_eq_zero.mp zero

/-- The complete analytic trace polynomial is the actual finite integer
generator's polynomial, so no uncomputed positive residual is assumed. -/
theorem complex_trace_coefficient_eq_complete (zeta : ℂˣ)
    (ell terms i : ℕ) [NeZero ell]
    (primitive : IsPrimitiveRoot zeta ell) (stage : i ≤ ell+1) :
    traceCoefficient (R := ℂ) ell terms i = sourceExtractedCoefficient ell i := by
  rw [← complex_extracted_coefficient_eq_integral zeta ell terms i primitive stage]
  exact finite_extracted_eq_complete zeta ell i terms primitive (NeZero.pos ell) stage

theorem complex_target_eq_normalized (zeta : ℂˣ)
    (ell terms i n : ℕ) [NeZero ell] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (stage : i ≤ ell+1)
    (inside : n < sourcePrecision ell terms) :
    SEAEtaFiniteHostLoop.finiteTargetCell (R := ℂ) ell
        (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell) i
        (sourcePrecision ell terms) n =
      normalizedPolynomialCell (jUnitCoefficient (R := ℂ))
        (traceCoefficient (R := ℂ) ell terms i) (sourceWeight ell i) n := by
  rw [← finite_complex_target_eq_integer_cell zeta ell terms i n primitive
    (NeZero.pos ell) inside, finite_target_eq_complete zeta ell i terms n primitive
    (NeZero.pos ell) inside, complete_trace_series_eq_normalized ell i prime n,
    complex_trace_coefficient_eq_complete zeta ell terms i primitive stage]

theorem integer_target_eq_normalized (zeta : ℂˣ)
    (ell terms i n : ℕ) [NeZero ell] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (stage : i ≤ ell+1)
    (inside : n < sourcePrecision ell terms) :
    SEAEtaFiniteHostLoop.finiteTargetCell (R := ℤ) ell
        (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell) i
        (sourcePrecision ell terms) n =
      normalizedPolynomialCell (jUnitCoefficient (R := ℤ))
        (traceCoefficient (R := ℤ) ell terms i) (sourceWeight ell i) n := by
  apply Int.cast_injective (α := ℂ)
  change (Int.castRingHom ℂ) _ = (Int.castRingHom ℂ) _
  rw [finite_target_map, normalized_cell_map]
  have unitMap : (fun k => (Int.castRingHom ℂ) (jUnitCoefficient (R := ℤ) k)) =
      jUnitCoefficient (R := ℂ) := funext (j_unit_map (Int.castRingHom ℂ))
  have coefficientMap : (fun k => (Int.castRingHom ℂ)
      (traceCoefficient (R := ℤ) ell terms i k)) =
      traceCoefficient (R := ℂ) ell terms i :=
    funext (trace_coefficient_map (Int.castRingHom ℂ) ell terms i)
  rw [unitMap, coefficientMap]
  exact complex_target_eq_normalized zeta ell terms i n prime primitive stage inside

/-- Reduction of the proved integer identity yields every retained trace
cell over every coefficient ring, including admissible prime fields. -/
theorem ring_target_eq_normalized {R : Type*} [CommRing R] (zeta : ℂˣ)
    (ell terms i n : ℕ) [NeZero ell] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (stage : i ≤ ell+1)
    (inside : n < sourcePrecision ell terms) :
    SEAEtaFiniteHostLoop.finiteTargetCell (R := R) ell
        (SEAEtaParameters.sourceS ell) (SEAEtaParameters.sourceV ell) i
        (sourcePrecision ell terms) n =
      normalizedPolynomialCell (jUnitCoefficient (R := R))
        (traceCoefficient (R := R) ell terms i) (sourceWeight ell i) n := by
  have h := congrArg (Int.castRingHom R)
    (integer_target_eq_normalized zeta ell terms i n prime primitive stage inside)
  rw [finite_target_map, normalized_cell_map] at h
  have unitMap : (fun k => (Int.castRingHom R) (jUnitCoefficient (R := ℤ) k)) =
      jUnitCoefficient (R := R) := funext (j_unit_map (Int.castRingHom R))
  have coefficientMap : (fun k => (Int.castRingHom R)
      (traceCoefficient (R := ℤ) ell terms i k)) =
      traceCoefficient (R := R) ell terms i :=
    funext (trace_coefficient_map (Int.castRingHom R) ell terms i)
  rwa [unitMap, coefficientMap] at h

end Cryptopals.SEAEtaTraceSeriesIdentity59
