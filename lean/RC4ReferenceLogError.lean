import RC4LogApprox
import RC4ReferenceCountCaps

/-! A uniform eight-term rational-log approximation for both published
    RC4 reference rows. This bounds mathematical truncation error; any
    host fixed-point rounding is a separate bound. -/
namespace Cryptopals.RC4ReferenceLogError

open Cryptopals.RC4LogApprox

private theorem coordinate_bound (a : ℝ)
    (lower : (137000000000 : ℝ) ≤ a)
    (upper : a ≤ 143000000000) :
    |(a - 137438953472) / (a + 137438953472)| ≤ (1 / 32 : ℝ) := by
  have hden : 0 < a + 137438953472 := by linarith
  rw [abs_div, abs_of_pos hden]
  apply (div_le_iff₀ hden).mpr
  rcases le_total a (137438953472 : ℝ) with h | h
  · rw [abs_sub_comm, abs_of_nonneg (sub_nonneg.mpr h)]
    nlinarith
  · rw [abs_of_nonneg (sub_nonneg.mpr h)]
    nlinarith

/-- The same eight-term error bound works for every positive reference count
    in this checked interval, including a fresh sampled table if its bins
    pass the interval guard. -/
theorem bounded_eight_term_error (a : ℝ)
    (lower : (137000000000 : ℝ) ≤ a)
    (upper : a ≤ 143000000000) :
    |Real.log (a / 137438953472) -
      centeredLogPolynomial a 137438953472 8| ≤ (1 / 2 : ℝ) ^ 83 := by
  let x : ℝ := (a - 137438953472) / (a + 137438953472)
  have ha : 0 < a := by linarith
  have hx := coordinate_bound a lower upper
  have hx2 : x ^ 2 ≤ (1 / 32 : ℝ) ^ 2 := by
    apply sq_le_sq.mpr
    simpa [x] using hx
  have hden : 0 < 1 - x ^ 2 := by
    norm_num at hx2 ⊢
    linarith
  have approximation := centered_log_polynomial_error
    a 137438953472 ha (by norm_num) 8
  dsimp only at approximation
  calc
    |Real.log (a / 137438953472) -
      centeredLogPolynomial a 137438953472 8| ≤
        2 * |x| ^ 17 / (1 - x ^ 2) := by simpa [x] using approximation
    _ ≤ 2 * (1 / 32 : ℝ) ^ 17 /
          (1 - (1 / 32 : ℝ) ^ 2) := by
        gcongr
    _ ≤ (1 / 2 : ℝ) ^ 83 := by norm_num

theorem z16_eight_term_error (value : Fin 256) :
    |Real.log ((RC4ReferenceCounts.z16Count value : ℝ) / 137438953472) -
      centeredLogPolynomial (RC4ReferenceCounts.z16Count value) 137438953472 8| ≤
        (1 / 2 : ℝ) ^ 83 := by
  exact bounded_eight_term_error _
    (by exact_mod_cast (le_trans
      (by decide : 137000000000 ≤ 137266888856)
      (RC4ReferenceCountCaps.z16_min_count value)))
    (by exact_mod_cast (le_trans
      (RC4ReferenceCountCaps.z16_max_count value)
      (by decide : 142334119071 ≤ 143000000000)))

theorem z32_eight_term_error (value : Fin 256) :
    |Real.log ((RC4ReferenceCounts.z32Count value : ℝ) / 137438953472) -
      centeredLogPolynomial (RC4ReferenceCounts.z32Count value) 137438953472 8| ≤
        (1 / 2 : ℝ) ^ 83 := by
  exact bounded_eight_term_error _
    (by exact_mod_cast (le_trans
      (by decide : 137000000000 ≤ 137301272674)
      (RC4ReferenceCountCaps.z32_min_count value)))
    (by exact_mod_cast (le_trans
      (RC4ReferenceCountCaps.z32_max_count value)
      (by decide : 140732139806 ≤ 143000000000)))

end Cryptopals.RC4ReferenceLogError
