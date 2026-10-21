import RC4ReferenceLogError

/-! Mathematical model of floor-scaled integer weights. The host's
    common-denominator arithmetic still needs a source-to-model check. -/
namespace Cryptopals.RC4ReferenceFixedWeight

open Cryptopals.RC4LogApprox

noncomputable def weight (count : Nat) : Int :=
  ⌊((2 : ℝ) ^ 96) * centeredLogPolynomial count 137438953472 8⌋

theorem floor_scaled_error (polynomial : ℝ) (scale : ℝ)
    (positive : 0 < scale) :
    |(⌊scale * polynomial⌋ : ℝ) / scale - polynomial| ≤ 1 / scale := by
  have lower := Int.floor_le (scale * polynomial)
  have upper := Int.lt_floor_add_one (scale * polynomial)
  have distance : |(⌊scale * polynomial⌋ : ℝ) -
      scale * polynomial| ≤ 1 := by
    apply abs_le.mpr
    constructor <;> linarith
  have identity :
      (⌊scale * polynomial⌋ : ℝ) / scale - polynomial =
        ((⌊scale * polynomial⌋ : ℝ) - scale * polynomial) / scale := by
    field_simp
  rw [identity, abs_div, abs_of_pos positive]
  exact div_le_div_of_nonneg_right distance (le_of_lt positive)

/-- A uniform host-weight error for any count passing the same numerical
    interval guard as the authors' published bins. -/
theorem bounded_weight_error (count : Nat)
    (lower : (137000000000 : ℝ) ≤ count)
    (upper : (count : ℝ) ≤ 143000000000) :
    |Real.log ((count : ℝ) / 137438953472) -
      (weight count : ℝ) / (2 : ℝ) ^ 96| ≤
        (1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96 := by
  have hlog := RC4ReferenceLogError.bounded_eight_term_error
    (count : ℝ) lower upper
  have hfloor := floor_scaled_error
    (centeredLogPolynomial count 137438953472 8)
    ((2 : ℝ) ^ 96) (by positivity)
  change |(weight count : ℝ) / (2 : ℝ) ^ 96 -
    centeredLogPolynomial count 137438953472 8| ≤
      1 / (2 : ℝ) ^ 96 at hfloor
  have triangle := abs_sub_le
    (Real.log ((count : ℝ) / 137438953472))
    (centeredLogPolynomial count 137438953472 8)
    ((weight count : ℝ) / (2 : ℝ) ^ 96)
  rw [abs_sub_comm] at hfloor
  norm_num at hfloor ⊢
  linarith

theorem z16_weight_error (value : Fin 256) :
    |Real.log ((RC4ReferenceCounts.z16Count value : ℝ) / 137438953472) -
      (weight (RC4ReferenceCounts.z16Count value) : ℝ) / (2 : ℝ) ^ 96| ≤
        (1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96 := by
  exact bounded_weight_error _
    (by exact_mod_cast (le_trans
      (by decide : 137000000000 ≤ 137266888856)
      (RC4ReferenceCountCaps.z16_min_count value)))
    (by exact_mod_cast (le_trans
      (RC4ReferenceCountCaps.z16_max_count value)
      (by decide : 142334119071 ≤ 143000000000)))

theorem z32_weight_error (value : Fin 256) :
    |Real.log ((RC4ReferenceCounts.z32Count value : ℝ) / 137438953472) -
      (weight (RC4ReferenceCounts.z32Count value) : ℝ) / (2 : ℝ) ^ 96| ≤
        (1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96 := by
  exact bounded_weight_error _
    (by exact_mod_cast (le_trans
      (by decide : 137000000000 ≤ 137301272674)
      (RC4ReferenceCountCaps.z32_min_count value)))
    (by exact_mod_cast (le_trans
      (RC4ReferenceCountCaps.z32_max_count value)
      (by decide : 140732139806 ≤ 143000000000)))

end Cryptopals.RC4ReferenceFixedWeight
