import RC4ReferenceFixedWeight
import RC4ReferenceRobustMoment

/-! The host centers log counts at 2^37. The normalized reference law
    uses 2^45, so every candidate's score differs by the same log(256)
    per sample. -/
namespace Cryptopals.RC4ReferenceNormalizedWeight

open Cryptopals.RC4ReferenceRobustMoment

abbrev Byte := Fin 256

noncomputable def approximate16 (value : Byte) : ℝ :=
  (RC4ReferenceFixedWeight.weight (RC4ReferenceCounts.z16Count value) : ℝ) /
    (2 : ℝ) ^ 96 - Real.log 256

noncomputable def approximate32 (value : Byte) : ℝ :=
  (RC4ReferenceFixedWeight.weight (RC4ReferenceCounts.z32Count value) : ℝ) /
    (2 : ℝ) ^ 96 - Real.log 256

theorem normalized_log_identity (count : Nat) (positive : 0 < count) :
    Real.log ((count : ℝ) / RC4ReferenceCounts.sampleCount) =
      Real.log ((count : ℝ) / 137438953472) - Real.log 256 := by
  have ratio : (count : ℝ) / RC4ReferenceCounts.sampleCount =
      ((count : ℝ) / 137438953472) / 256 := by
    norm_num [RC4ReferenceCounts.sampleCount]
    ring
  rw [ratio, Real.log_div (by positivity) (by norm_num)]

/-- A fresh reference table passing the checked bin interval has the same
    normalized log-weight error as the pinned published table. -/
theorem bounded_normalized_weight_error (count : Nat)
    (lower : (137000000000 : ℝ) ≤ count)
    (upper : (count : ℝ) ≤ 143000000000) :
    |Real.log ((count : ℝ) / RC4ReferenceCounts.sampleCount) -
      ((RC4ReferenceFixedWeight.weight count : ℝ) / (2 : ℝ) ^ 96 -
        Real.log 256)| ≤
      (1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96 := by
  have positive : 0 < count := by
    have cast_positive : (0 : ℝ) < count := by linarith
    exact_mod_cast cast_positive
  rw [normalized_log_identity count positive]
  have identity :
      Real.log ((count : ℝ) / 137438953472) - Real.log 256 -
          ((RC4ReferenceFixedWeight.weight count : ℝ) / (2 : ℝ) ^ 96 -
            Real.log 256) =
        Real.log ((count : ℝ) / 137438953472) -
          (RC4ReferenceFixedWeight.weight count : ℝ) / (2 : ℝ) ^ 96 := by
    ring
  rw [identity]
  exact RC4ReferenceFixedWeight.bounded_weight_error count lower upper

theorem z16_normalized_weight_error (value : Byte) :
    |Real.log (q16 value) - approximate16 value| ≤
      (1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96 := by
  exact bounded_normalized_weight_error _
    (by exact_mod_cast (le_trans
      (by decide : 137000000000 ≤ 137266888856)
      (RC4ReferenceCountCaps.z16_min_count value)))
    (by exact_mod_cast (le_trans
      (RC4ReferenceCountCaps.z16_max_count value)
      (by decide : 142334119071 ≤ 143000000000)))

theorem z32_normalized_weight_error (value : Byte) :
    |Real.log (q32 value) - approximate32 value| ≤
      (1 / 2 : ℝ) ^ 83 + (1 / 2 : ℝ) ^ 96 := by
  exact bounded_normalized_weight_error _
    (by exact_mod_cast (le_trans
      (by decide : 137000000000 ≤ 137301272674)
      (RC4ReferenceCountCaps.z32_min_count value)))
    (by exact_mod_cast (le_trans
      (RC4ReferenceCountCaps.z32_max_count value)
      (by decide : 140732139806 ≤ 143000000000)))

end Cryptopals.RC4ReferenceNormalizedWeight
