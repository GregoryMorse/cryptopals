import RC4FixedReference

/-! A finite-sample tail bound for a fixed reference score. This theorem
    uses the true sample law for weights and a possibly different scoring
    law. Its event is the square-root product likelihood comparison; the
    numerical host score and key-source refinement are separate obligations. -/
namespace Cryptopals.RC4FixedReferenceTail

open Cryptopals.RC4Affinity
open Cryptopals.RC4FixedReference

abbrev Byte := Fin 256

noncomputable def referenceRatio (q : Byte → ℝ) (delta : Byte)
    {n : Nat} (sample : Fin n → Byte) : ℝ :=
  ∏ i : Fin n, Real.sqrt (q (sample i ^^^ delta) / q (sample i))

noncomputable def referenceBadMass (p q : Byte → ℝ)
    (delta : Byte) (n : Nat) : ℝ := by
  classical
  exact ∑ sample : Fin n → Byte,
    if 1 ≤ referenceRatio q delta sample then
      sampleWeight p sample else 0

/-- Mass where a rival's square-root likelihood ratio is within an
    exponential threshold of the true candidate. The threshold may be
    positive even when the rival does not win. -/
noncomputable def referenceNearBadMass (p q : Byte → ℝ)
    (delta : Byte) (n : Nat) (threshold : ℝ) : ℝ := by
  classical
  exact ∑ sample : Fin n → Byte,
    if Real.exp (-threshold) ≤ referenceRatio q delta sample then
      sampleWeight p sample else 0

noncomputable def referenceScore (q : Byte → ℝ)
    {n : Nat} (sample : Fin n → Byte) (delta : Byte) : ℝ :=
  ∏ i : Fin n, q (sample i ^^^ delta)

theorem reference_ratio_sq (q : Byte → ℝ) (delta : Byte)
    {n : Nat} (sample : Fin n → Byte)
    (nonnegative : ∀ value, 0 ≤ q value) :
    (referenceRatio q delta sample) ^ 2 =
      referenceScore q sample delta / referenceScore q sample 0 := by
  simp only [referenceRatio, referenceScore,
    ← Finset.prod_pow, Real.sq_sqrt
      (div_nonneg (nonnegative _) (nonnegative _)),
    ← Finset.prod_div_distrib]
  simp only [Fin.xor_zero]

theorem reference_score_beats_true_implies_ratio
    (q : Byte → ℝ) (delta : Byte)
    {n : Nat} (sample : Fin n → Byte)
    (positive : ∀ value, 0 < q value)
    (beats : referenceScore q sample 0 ≤
      referenceScore q sample delta) :
    1 ≤ referenceRatio q delta sample := by
  have denominator : 0 < referenceScore q sample 0 := by
    unfold referenceScore
    exact Finset.prod_pos (fun i _ => positive (sample i ^^^ 0))
  have hsq : 1 ≤ (referenceRatio q delta sample) ^ 2 := by
    rw [reference_ratio_sq q delta sample
      (fun value => le_of_lt (positive value))]
    exact (le_div_iff₀ denominator).mpr (by simpa using beats)
  have hr : 0 ≤ referenceRatio q delta sample := by
    unfold referenceRatio
    exact Finset.prod_nonneg (fun i _ => Real.sqrt_nonneg _)
  nlinarith

theorem reference_score_near_true_implies_ratio
    (q : Byte → ℝ) (delta : Byte) (threshold : ℝ)
    {n : Nat} (sample : Fin n → Byte)
    (positive : ∀ value, 0 < q value)
    (near : (Real.exp (-threshold)) ^ 2 *
        referenceScore q sample 0 ≤ referenceScore q sample delta) :
    Real.exp (-threshold) ≤ referenceRatio q delta sample := by
  have denominator : 0 < referenceScore q sample 0 := by
    unfold referenceScore
    exact Finset.prod_pos (fun i _ => positive (sample i ^^^ 0))
  have hsq : (Real.exp (-threshold)) ^ 2 ≤
      (referenceRatio q delta sample) ^ 2 := by
    rw [reference_ratio_sq q delta sample
      (fun value => le_of_lt (positive value))]
    exact (le_div_iff₀ denominator).mpr near
  have hr : 0 ≤ referenceRatio q delta sample := by
    unfold referenceRatio
    exact Finset.prod_nonneg (fun i _ => Real.sqrt_nonneg _)
  nlinarith [Real.exp_pos (-threshold)]

theorem reference_bad_mass_le_moment_pow
    (p q : Byte → ℝ) (delta : Byte) (n : Nat)
    (nonnegative : ∀ value, 0 ≤ p value) :
    referenceBadMass p q delta n ≤ (scoreMoment p q delta) ^ n := by
  classical
  have weight_nonnegative (sample : Fin n → Byte) :
      0 ≤ sampleWeight p sample := by
    unfold sampleWeight
    exact Finset.prod_nonneg (fun i _ => nonnegative (sample i))
  have ratio_nonnegative (sample : Fin n → Byte) :
      0 ≤ referenceRatio q delta sample := by
    unfold referenceRatio
    exact Finset.prod_nonneg (fun i _ => Real.sqrt_nonneg _)
  calc
    referenceBadMass p q delta n ≤
        ∑ sample : Fin n → Byte,
          sampleWeight p sample * referenceRatio q delta sample := by
      unfold referenceBadMass
      apply Finset.sum_le_sum
      intro sample _
      split_ifs with beats
      · nlinarith [mul_nonneg (weight_nonnegative sample)
          (sub_nonneg.mpr beats)]
      · exact mul_nonneg (weight_nonnegative sample)
          (ratio_nonnegative sample)
    _ = (scoreMoment p q delta) ^ n := by
      simp only [sampleWeight, referenceRatio, ← Finset.prod_mul_distrib]
      exact (Fintype.sum_pow (fun value : Byte =>
        p value * Real.sqrt (q (value ^^^ delta) / q value)) n).symm

theorem reference_near_bad_mass_le_moment_pow
    (p q : Byte → ℝ) (delta : Byte) (n : Nat) (threshold : ℝ)
    (nonnegative : ∀ value, 0 ≤ p value) :
    referenceNearBadMass p q delta n threshold ≤
      Real.exp threshold * (scoreMoment p q delta) ^ n := by
  classical
  have weight_nonnegative (sample : Fin n → Byte) :
      0 ≤ sampleWeight p sample := by
    unfold sampleWeight
    exact Finset.prod_nonneg (fun i _ => nonnegative (sample i))
  have ratio_nonnegative (sample : Fin n → Byte) :
      0 ≤ referenceRatio q delta sample := by
    unfold referenceRatio
    exact Finset.prod_nonneg (fun i _ => Real.sqrt_nonneg _)
  have exp_inverse : Real.exp threshold * Real.exp (-threshold) = 1 := by
    rw [← Real.exp_add]
    simp
  calc
    referenceNearBadMass p q delta n threshold ≤
        ∑ sample : Fin n → Byte,
          Real.exp threshold * sampleWeight p sample *
            referenceRatio q delta sample := by
      unfold referenceNearBadMass
      apply Finset.sum_le_sum
      intro sample _
      split_ifs with near
      · have scaled := mul_le_mul_of_nonneg_left near
          (mul_nonneg (Real.exp_pos threshold).le (weight_nonnegative sample))
        calc
          sampleWeight p sample = sampleWeight p sample *
              (Real.exp threshold * Real.exp (-threshold)) := by
            rw [exp_inverse, mul_one]
          _ = Real.exp threshold * sampleWeight p sample *
              Real.exp (-threshold) := by ring
          _ ≤ _ := scaled
      · exact mul_nonneg
          (mul_nonneg (Real.exp_pos threshold).le (weight_nonnegative sample))
          (ratio_nonnegative sample)
    _ = Real.exp threshold * (scoreMoment p q delta) ^ n := by
      calc
        _ = Real.exp threshold *
            (∑ sample : Fin n → Byte,
              sampleWeight p sample * referenceRatio q delta sample) := by
          rw [Finset.mul_sum]
          apply Finset.sum_congr rfl
          intro sample _
          ring
        _ = _ := by
          congr 1
          simp only [sampleWeight, referenceRatio, ← Finset.prod_mul_distrib]
          exact (Fintype.sum_pow (fun value : Byte =>
            p value * Real.sqrt (q (value ^^^ delta) / q value)) n).symm

theorem aggregate_budget_of_exponent (bits : Nat) (h : ℝ) (n : Nat)
    (base_nonnegative : 0 ≤ 1 - h)
    (exponent : ((bits + 13 : Nat) : ℝ) ≤ n * h) :
    7650 * (1 - h) ^ n ≤ (1 / 2 : ℝ) ^ bits := by
  have base_le : 1 - h ≤ Real.exp (-h) := by
    have e := Real.add_one_le_exp (-h)
    linarith
  have power_le : (1 - h) ^ n ≤ Real.exp (-h) ^ n :=
    pow_le_pow_left₀ base_nonnegative base_le _
  have exp_power : Real.exp (-h) ^ n =
      Real.exp (-(n * h)) := by
    rw [← Real.exp_nat_mul]
    congr 1
    ring
  have exp_bound : Real.exp (-(n * h)) ≤
      Real.exp (-((bits + 13 : Nat) : ℝ)) :=
    Real.exp_le_exp.mpr (by linarith)
  have exp_half : Real.exp (-((bits + 13 : Nat) : ℝ)) ≤
      (1 / 2 : ℝ) ^ (bits + 13) := by
    have hbase : Real.exp (-1) ≤ (1 / 2 : ℝ) :=
      le_of_lt Real.exp_neg_one_lt_half
    have hpow := pow_le_pow_left₀ (le_of_lt (Real.exp_pos _)) hbase (bits + 13)
    have heq : Real.exp (-((bits + 13 : Nat) : ℝ)) =
        Real.exp (-1) ^ (bits + 13) := by
      simpa using (Real.exp_nat_mul (-1) (bits + 13))
    rw [heq]
    exact hpow
  calc
    7650 * (1 - h) ^ n ≤ 7650 * Real.exp (-h) ^ n :=
      mul_le_mul_of_nonneg_left power_le (by norm_num)
    _ = 7650 * Real.exp (-(n * h)) := by rw [exp_power]
    _ ≤ 7650 * Real.exp (-((bits + 13 : Nat) : ℝ)) :=
      mul_le_mul_of_nonneg_left exp_bound (by norm_num)
    _ ≤ 7650 * (1 / 2 : ℝ) ^ (bits + 13) :=
      mul_le_mul_of_nonneg_left exp_half (by norm_num)
    _ ≤ (1 / 2 : ℝ) ^ bits := by
      rw [pow_add]
      have factor : (7650 : ℝ) * (1 / 2 : ℝ) ^ 13 ≤ 1 := by norm_num
      nlinarith [mul_nonneg (sub_nonneg.mpr factor)
        (pow_nonneg (by norm_num : (0 : ℝ) ≤ 1 / 2) bits)]

theorem aggregate_near_budget_of_exponent
    (bits : Nat) (h threshold : ℝ) (n : Nat)
    (base_nonnegative : 0 ≤ 1 - h)
    (exponent : ((bits + 13 : Nat) : ℝ) ≤ n * h - threshold) :
    7650 * Real.exp threshold * (1 - h) ^ n ≤
      (1 / 2 : ℝ) ^ bits := by
  have base_le : 1 - h ≤ Real.exp (-h) := by
    have e := Real.add_one_le_exp (-h)
    linarith
  have power_le : (1 - h) ^ n ≤ Real.exp (-h) ^ n :=
    pow_le_pow_left₀ base_nonnegative base_le _
  have exp_power : Real.exp threshold * Real.exp (-h) ^ n =
      Real.exp (threshold - n * h) := by
    rw [← Real.exp_nat_mul, ← Real.exp_add]
    congr 1
    ring
  have exp_bound : Real.exp (threshold - n * h) ≤
      Real.exp (-((bits + 13 : Nat) : ℝ)) :=
    Real.exp_le_exp.mpr (by linarith)
  have exp_half : Real.exp (-((bits + 13 : Nat) : ℝ)) ≤
      (1 / 2 : ℝ) ^ (bits + 13) := by
    have hbase : Real.exp (-1) ≤ (1 / 2 : ℝ) :=
      le_of_lt Real.exp_neg_one_lt_half
    have hpow := pow_le_pow_left₀ (le_of_lt (Real.exp_pos _)) hbase (bits + 13)
    have heq : Real.exp (-((bits + 13 : Nat) : ℝ)) =
        Real.exp (-1) ^ (bits + 13) := by
      simpa using (Real.exp_nat_mul (-1) (bits + 13))
    rw [heq]
    exact hpow
  calc
    7650 * Real.exp threshold * (1 - h) ^ n ≤
        7650 * Real.exp threshold * Real.exp (-h) ^ n := by
      exact mul_le_mul_of_nonneg_left power_le
        (mul_nonneg (by norm_num) (Real.exp_pos _).le)
    _ = 7650 * Real.exp (threshold - n * h) := by rw [mul_assoc, exp_power]
    _ ≤ 7650 * Real.exp (-((bits + 13 : Nat) : ℝ)) :=
      mul_le_mul_of_nonneg_left exp_bound (by norm_num)
    _ ≤ 7650 * (1 / 2 : ℝ) ^ (bits + 13) :=
      mul_le_mul_of_nonneg_left exp_half (by norm_num)
    _ ≤ (1 / 2 : ℝ) ^ bits := by
      rw [pow_add]
      have factor : (7650 : ℝ) * (1 / 2 : ℝ) ^ 13 ≤ 1 := by norm_num
      nlinarith [mul_nonneg (sub_nonneg.mpr factor)
        (pow_nonneg (by norm_num : (0 : ℝ) ≤ 1 / 2) bits)]

theorem aggregate_reference_bad_mass_bound
    (p q : Fin 30 → Byte → ℝ) (delta : Fin 255 → Byte)
    (n : Nat) (a : ℝ)
    (upper : ∀ position rival,
      referenceBadMass (p position) (q position) (delta rival) n ≤ a) :
    (∑ position : Fin 30, ∑ rival : Fin 255,
      referenceBadMass (p position) (q position) (delta rival) n) ≤
        7650 * a := by
  calc
    _ ≤ ∑ position : Fin 30, ∑ _rival : Fin 255, a := by
      apply Finset.sum_le_sum
      intro position _
      apply Finset.sum_le_sum
      intro rival _
      exact upper position rival
    _ = 7650 * a := by
      simp [Finset.sum_const, nsmul_eq_mul]
      ring

theorem aggregate_near_reference_bad_mass_bound
    (p q : Fin 30 → Byte → ℝ) (delta : Fin 255 → Byte)
    (n : Nat) (threshold a : ℝ)
    (upper : ∀ position rival,
      referenceNearBadMass (p position) (q position)
        (delta rival) n threshold ≤ a) :
    (∑ position : Fin 30, ∑ rival : Fin 255,
      referenceNearBadMass (p position) (q position)
        (delta rival) n threshold) ≤ 7650 * a := by
  calc
    _ ≤ ∑ position : Fin 30, ∑ _rival : Fin 255, a := by
      apply Finset.sum_le_sum
      intro position _
      apply Finset.sum_le_sum
      intro rival _
      exact upper position rival
    _ = 7650 * a := by
      simp [Finset.sum_const, nsmul_eq_mul]
      ring

end Cryptopals.RC4FixedReferenceTail
