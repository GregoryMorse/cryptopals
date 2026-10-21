import SEAEtaCosetTraceBridge
import SEAEtaAnalyticFiniteRow
import Mathlib.NumberTheory.ModularForms.QExpansion
import Mathlib.Tactic

/-! Convert the source's convergent complete coefficient stream into a
quantitative cusp-growth statement for the globally invariant trace. -/
namespace Cryptopals.SEAEtaCuspGrowth

open scoped MatrixGroups ModularForm

theorem series_value_continuous_at_zero (a : ℕ → ℂ) (x₀ : ℂ)
    (nonzero : x₀ ≠ 0)
    (summable : Summable fun n => ‖a n * x₀ ^ n‖) :
    ContinuousAt (fun x => SEAEtaAnalyticEvaluation.seriesValue a x) 0 := by
  let p : FormalMultilinearSeries ℂ ℂ ℂ := .ofScalars ℂ a
  let r : NNReal := ⟨‖x₀‖, norm_nonneg _⟩
  have radius : (r : ENNReal) ≤ p.radius := by
    apply p.le_radius_of_summable_norm
    have hr : (r : ℝ) = ‖x₀‖ := rfl
    simpa only [p, FormalMultilinearSeries.ofScalars_norm, hr,
      norm_mul, norm_pow] using summable
  have positive : 0 < p.radius := by
    apply lt_of_lt_of_le _ radius
    exact_mod_cast (norm_pos_iff.mpr nonzero)
  have continuous := (p.hasFPowerSeriesOnBall positive).hasFPowerSeriesAt.continuousAt
  have same : p.sum = (fun x => SEAEtaAnalyticEvaluation.seriesValue a x) := by
    funext x
    simpa [p, FormalMultilinearSeries.ofScalarsSum,
      SEAEtaAnalyticEvaluation.seriesValue, smul_eq_mul] using
      (FormalMultilinearSeries.ofScalars_sum_eq (E := ℂ) a x)
  rw [← same]
  exact continuous

/-- The complete ordinary-plus-Fricke coefficient stream has an absolutely
convergent value at every point of the source's explicit cusp disk. -/
theorem complete_coefficient_abs_summable_local (z : ℂ) (ell i : ℕ)
    (positive : 0 < ell)
    (nearCusp : 2 * ‖SEAEtaAnalyticExpansion.q (z / ell)‖ < 1) :
    Summable fun n => ‖SEAEtaAnalyticFiniteRow.completeCoefficient ell i n *
      (SEAEtaAnalyticExpansion.q z) ^ n‖ := by
  let x := SEAEtaAnalyticExpansion.q z
  let s := SEAEtaParameters.sourceS ell
  let v := SEAEtaParameters.sourceV ell
  let shift := i*v + i*v/ell
  let scale := SEAEtaExceptionalScale.sourceScale (F := ℂ) ell s i
  let ordinary : ℕ → ℂ := fun n => (ell : ℂ) * PowerSeries.coeff
    (SEAEtaPhase.sourceIndex ell v i n)
    (((SEAEtaFormalUnit.formalQuotient (R := ℂ) ell)^(2*s))^i)
  let reciprocal : ℕ → ℂ := fun n =>
    SEAEtaPowerStreams.powerStream
      (SEAEtaPhase.inverseUnitCoefficient
        (SEAEtaHostRow.exactUnit (F := ℂ) ell s)) i n
  have ordinarySummable : Summable fun n => ‖ordinary n * x^n‖ := by
    exact SEAEtaAnalyticFiniteRow.ordinary_source_abs_summable_local
      z ell i positive nearCusp
  have small : 2 * ‖x‖ < 1 :=
    SEAEtaAnalyticPowerSum.cusp_bound_descends z ell positive nearCusp
  have reciprocalSummable : Summable fun n => ‖reciprocal n * x^n‖ := by
    exact SEAEtaAnalyticEvaluation.power_stream_abs_summable _ x
      (SEAEtaAnalyticExceptional.manual_reciprocal_abs_summable_local
        ell s positive x small) i
  have shiftedSummable : Summable fun n =>
      ‖(if shift ≤ n then scale * reciprocal (n-shift) else 0) * x^n‖ := by
    apply (summable_nat_add_iff shift).mp
    convert reciprocalSummable.mul_left ‖scale * x^shift‖ using 1
    funext n
    simp [pow_add, mul_comm, mul_left_comm, mul_assoc]
  apply Summable.of_nonneg_of_le (fun _ => norm_nonneg _)
    (fun n => ?_) (ordinarySummable.add shiftedSummable)
  have scaleEq : scale = (ell : ℂ)^(s*i) :=
    SEAEtaExceptionalScale.source_scale_value ell s i
  rw [scaleEq]
  change ‖(ordinary n +
    (if shift ≤ n then (ell : ℂ)^(s*i) * reciprocal (n-shift) else 0)) * x^n‖ ≤ _
  rw [add_mul]
  exact norm_add_le _ _

theorem q_div_eq_qParam (z : ℂ) (ell : ℕ) :
    SEAEtaAnalyticExpansion.q (z / ell) =
      Function.Periodic.qParam (ell : ℝ) z := by
  simp [SEAEtaAnalyticExpansion.q, Function.Periodic.qParam]
  congr 1
  ring

theorem q_div_tendsto_zero (ell : ℕ) (positive : 0 < ell) :
    Filter.Tendsto (fun z : UpperHalfPlane =>
      SEAEtaAnalyticExpansion.q ((z : ℂ) / ell))
      UpperHalfPlane.atImInfty (nhds (0 : ℂ)) := by
  simpa only [q_div_eq_qParam] using
    (UpperHalfPlane.qParam_tendsto_atImInfty
      (show (0 : ℝ) < ell by exact_mod_cast positive))

theorem eventually_near_cusp (ell : ℕ) (positive : 0 < ell) :
    ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      2 * ‖SEAEtaAnalyticExpansion.q ((z : ℂ) / ell)‖ < 1 := by
  have continuous : ContinuousAt (fun x : ℂ => 2 * ‖x‖) 0 := by fun_prop
  have approaching := continuous.tendsto.comp (q_div_tendsto_zero ell positive)
  have small : {y : ℝ | y < 1} ∈ nhds (2 * ‖(0 : ℂ)‖) := by
    change Set.Iio (1 : ℝ) ∈ nhds (2 * ‖(0 : ℂ)‖)
    simpa using (Iio_mem_nhds (by norm_num : (0 : ℝ) < 1))
  simpa using approaching.eventually small

/-- The exact pole-removed SEA Newton power sum tends to its constant source
coefficient at the unique level-one cusp. -/
theorem cusp_pole_removed_limit (ell i : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) :
    Filter.Tendsto (fun z : UpperHalfPlane =>
      (SEAEtaAnalyticExpansion.q (z : ℂ)) ^
          (i * SEAEtaParameters.sourceV ell / ell) *
        SEAEtaTraceDescent.frickeTrace ell i z)
      UpperHalfPlane.atImInfty
      (nhds (SEAEtaAnalyticFiniteRow.completeCoefficient ell i 0)) := by
  have positive : 0 < ell := Nat.pos_of_ne_zero (NeZero.ne ell)
  obtain ⟨z₀, near₀⟩ := (eventually_near_cusp ell positive).exists
  let a := SEAEtaAnalyticFiniteRow.completeCoefficient ell i
  let x₀ := SEAEtaAnalyticExpansion.q (z₀ : ℂ)
  have nonzero : x₀ ≠ 0 := SEAEtaAnalyticPowerSum.q_nonzero _
  have summable : Summable fun n => ‖a n * x₀ ^ n‖ :=
    complete_coefficient_abs_summable_local (z₀ : ℂ) ell i positive near₀
  have continuous := series_value_continuous_at_zero a x₀ nonzero summable
  have qLimit : Filter.Tendsto
      (fun z : UpperHalfPlane => SEAEtaAnalyticExpansion.q (z : ℂ))
      UpperHalfPlane.atImInfty (nhds (0 : ℂ)) := by
    simpa only [SEAEtaAnalyticExpansion.q] using
      (UpperHalfPlane.qParam_tendsto_atImInfty (show (0 : ℝ) < 1 by norm_num))
  have seriesLimit := continuous.tendsto.comp qLimit
  have constant : SEAEtaAnalyticEvaluation.seriesValue a 0 = a 0 := by
    unfold SEAEtaAnalyticEvaluation.seriesValue
    rw [tsum_eq_single 0]
    · simp
    · intro n hn
      simp [zero_pow hn]
  rw [constant] at seriesLimit
  have localIdentity : ∀ᶠ z : UpperHalfPlane in UpperHalfPlane.atImInfty,
      SEAEtaAnalyticEvaluation.seriesValue a
          (SEAEtaAnalyticExpansion.q (z : ℂ)) =
        (SEAEtaAnalyticExpansion.q (z : ℂ)) ^
          (i * SEAEtaParameters.sourceV ell / ell) *
          SEAEtaTraceDescent.frickeTrace ell i z := by
    filter_upwards [eventually_near_cusp ell positive] with z near
    rw [SEAEtaAnalyticFiniteRow.complete_coefficient_analytic_value_local
      (z : ℂ) ell i positive z.2 near]
    rw [SEAEtaCosetTraceBridge.fricke_trace_eq_proposed ell i prime z,
      SEAEtaTraceDescent.proposed_coset_sum_eq_analytic ell i z]
  exact seriesLimit.congr' localIdentity

theorem cusp_pole_removed_bounded (ell i : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) :
    UpperHalfPlane.IsBoundedAtImInfty (fun z : UpperHalfPlane =>
      (SEAEtaAnalyticExpansion.q (z : ℂ)) ^
          (i * SEAEtaParameters.sourceV ell / ell) *
        SEAEtaTraceDescent.frickeTrace ell i z) :=
  (cusp_pole_removed_limit ell i prime).isBigO_one ℝ

/-- The same pole budget applies after every integral modular transform,
because the complete trace is already level-one invariant. -/
theorem every_modular_cusp_pole_bound (ell i : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    UpperHalfPlane.IsBoundedAtImInfty (fun z : UpperHalfPlane =>
      (SEAEtaAnalyticExpansion.q (z : ℂ)) ^
          (i * SEAEtaParameters.sourceV ell / ell) *
        SEAEtaTraceDescent.frickeTrace ell i (A • z)) := by
  convert cusp_pole_removed_bounded ell i prime using 1
  funext z
  rw [SEAEtaTraceDescent.fricke_trace_level_one ell i A z]

end Cryptopals.SEAEtaCuspGrowth
