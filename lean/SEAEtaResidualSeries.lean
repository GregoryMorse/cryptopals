import SEAEtaCuspGrowth
import Mathlib.Tactic

/-! Analytic residual estimates needed to turn the source's finite
pole-cell elimination into a global polynomial identity. -/
namespace Cryptopals.SEAEtaResidualSeries

open scoped MatrixGroups ModularForm BigOperators

theorem series_value_shift_of_prefix_zero (a : ℕ → ℂ) (w : ℕ) (x : ℂ)
    (summable : Summable fun n => a n * x ^ n)
    (hzero : ∀ n < w, a n = 0) :
    SEAEtaAnalyticEvaluation.seriesValue a x =
      x ^ w * SEAEtaAnalyticEvaluation.seriesValue (fun n => a (n+w)) x := by
  have headZero : Finset.sum (Finset.range w) (fun n => a n * x^n) = 0 := by
    apply Finset.sum_eq_zero
    intro n hn
    rw [hzero n (Finset.mem_range.mp hn), zero_mul]
  have split := summable.sum_add_tsum_nat_add w
  rw [headZero, zero_add] at split
  calc
    SEAEtaAnalyticEvaluation.seriesValue a x =
        ∑' n, a (n+w) * x^(n+w) := split.symm
    _ = x^w * SEAEtaAnalyticEvaluation.seriesValue (fun n => a (n+w)) x := by
      unfold SEAEtaAnalyticEvaluation.seriesValue
      rw [← tsum_mul_left]
      apply tsum_congr
      intro n
      rw [pow_add]
      ring

theorem norm_summable_of_smaller_radius (a : ℕ → ℂ) (x₀ x : ℂ)
    (summable : Summable fun n => ‖a n * x₀ ^ n‖)
    (inside : ‖x‖ ≤ ‖x₀‖) :
    Summable fun n => ‖a n * x ^ n‖ := by
  apply Summable.of_nonneg_of_le (fun _ => norm_nonneg _) (fun n => ?_) summable
  simp only [norm_mul, norm_pow]
  gcongr

theorem norm_summable_shift (a : ℕ → ℂ) (w : ℕ) (x₀ : ℂ)
    (nonzero : x₀ ≠ 0)
    (summable : Summable fun n => ‖a n * x₀ ^ n‖) :
    Summable fun n => ‖a (n+w) * x₀ ^ n‖ := by
  have shifted : Summable fun n => ‖a (n+w) * x₀ ^ (n+w)‖ :=
    (summable_nat_add_iff w).mpr summable
  have normNonzero : ‖x₀ ^ w‖ ≠ 0 := by
    exact norm_ne_zero_iff.mpr (pow_ne_zero _ nonzero)
  convert shifted.mul_left (‖x₀ ^ w‖)⁻¹ using 1
  funext n
  rw [pow_add, norm_mul, norm_mul, inv_mul_eq_div]
  field_simp
  simp only [norm_mul, norm_pow]
  ring

/-- Cancelling all coefficients through the proposed pole degree forces the
pole-normalized residual to vanish as the local parameter tends to zero. -/
theorem pole_normalized_residual_tendsto_zero (a : ℕ → ℂ) (w : ℕ)
    (x₀ : ℂ) (nonzero : x₀ ≠ 0)
    (summable : Summable fun n => ‖a n * x₀ ^ n‖)
    (cancelled : ∀ n ≤ w, a n = 0) :
    Filter.Tendsto (fun x : ℂ =>
      SEAEtaAnalyticEvaluation.seriesValue a x / x ^ w)
      (nhdsWithin (0 : ℂ) {0}ᶜ) (nhds (0 : ℂ)) := by
  let tail : ℕ → ℂ := fun n => a (n + (w+1))
  have tailContinuous : ContinuousAt
      (fun x => SEAEtaAnalyticEvaluation.seriesValue tail x) 0 :=
    SEAEtaCuspGrowth.series_value_continuous_at_zero tail x₀ nonzero
      (norm_summable_shift a (w+1) x₀ nonzero summable)
  have productLimit : Filter.Tendsto
      (fun x : ℂ => x * SEAEtaAnalyticEvaluation.seriesValue tail x)
      (nhdsWithin (0 : ℂ) {0}ᶜ) (nhds (0 : ℂ)) := by
    have h := (continuousAt_id.mul tailContinuous).tendsto.mono_left
      (nhdsWithin_le_nhds (s := {0}ᶜ))
    change Filter.Tendsto (fun x : ℂ => x * SEAEtaAnalyticEvaluation.seriesValue tail x)
      (nhdsWithin (0 : ℂ) {0}ᶜ)
      (nhds (0 * SEAEtaAnalyticEvaluation.seriesValue tail 0)) at h
    simpa using h
  have positive : 0 < ‖x₀‖ := norm_pos_iff.mpr nonzero
  have small : ∀ᶠ x : ℂ in nhdsWithin (0 : ℂ) {0}ᶜ, ‖x‖ < ‖x₀‖ := by
    have h : ∀ᶠ x : ℂ in nhds (0 : ℂ), ‖x‖ < ‖x₀‖ := by
      have hb := Metric.ball_mem_nhds (0 : ℂ) positive
      filter_upwards [hb] with x hx
      simpa only [Metric.mem_ball, dist_zero_right] using hx
    exact h.filter_mono nhdsWithin_le_nhds
  have nonzeroEventually : ∀ᶠ x : ℂ in nhdsWithin (0 : ℂ) {0}ᶜ,
      x ≠ 0 := self_mem_nhdsWithin
  have equalEventually : ∀ᶠ x : ℂ in nhdsWithin (0 : ℂ) {0}ᶜ,
      SEAEtaAnalyticEvaluation.seriesValue a x / x ^ w =
        x * SEAEtaAnalyticEvaluation.seriesValue tail x := by
    filter_upwards [small, nonzeroEventually] with x smallX xNonzero
    have hsum := (norm_summable_of_smaller_radius a x₀ x summable smallX.le).of_norm
    have shifted := series_value_shift_of_prefix_zero a (w+1) x hsum
      (fun n hn => cancelled n (Nat.lt_succ_iff.mp hn))
    rw [shifted, pow_succ]
    field_simp [pow_ne_zero _ xNonzero]
    ring
  exact productLimit.congr' (by
    filter_upwards [equalEventually] with x hx
    exact hx.symm)

end Cryptopals.SEAEtaResidualSeries
