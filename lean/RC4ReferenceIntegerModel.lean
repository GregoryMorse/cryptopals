import RC4ReferenceScoreCertified

/-! Closed-form common-denominator arithmetic used by the Python/C#
    fixed-reference weights. Exponents and the 45045 common multiple
    match the host loops exactly. -/
namespace Cryptopals.RC4ReferenceIntegerModel

open Cryptopals.RC4LogApprox

def polynomialNumerator (count : Nat) : Int :=
  let u : Int := count - 137438953472
  let d : Int := count + 137438953472
  2 * ∑ i ∈ Finset.range 8,
    ((45045 / (2 * i + 1) : Nat) : Int) *
      u ^ (2 * i + 1) * d ^ (14 - 2 * i)

def polynomialDenominator (count : Nat) : Int :=
  45045 * ((count : Int) + 137438953472) ^ 15

def hostWeight (count : Nat) : Int :=
  (polynomialNumerator count * 2 ^ 96) / polynomialDenominator count

private theorem term_identity (u d : ℝ) (nonzero : d ≠ 0)
    (i : Nat) (hi : i ∈ Finset.range 8) :
    (((45045 / (2 * i + 1) : Nat) : Nat) : ℝ) *
        u ^ (2 * i + 1) * d ^ (14 - 2 * i) /
          (45045 * d ^ 15) =
      (u / d) ^ (2 * i + 1) / (2 * i + 1) := by
  have bound : i < 8 := Finset.mem_range.mp hi
  interval_cases i <;> norm_num <;> field_simp [nonzero] <;> ring

theorem common_denominator_identity (u d : ℝ) (nonzero : d ≠ 0) :
    (2 * ∑ i ∈ Finset.range 8,
      (((45045 / (2 * i + 1) : Nat) : Nat) : ℝ) *
        u ^ (2 * i + 1) * d ^ (14 - 2 * i)) /
          (45045 * d ^ 15) =
      2 * ∑ i ∈ Finset.range 8,
        (u / d) ^ (2 * i + 1) / (2 * i + 1) := by
  rw [mul_div_assoc, Finset.sum_div]
  congr 1
  apply Finset.sum_congr rfl
  intro i hi
  exact term_identity u d nonzero i hi

private theorem cast_numerator (count : Nat) :
    (polynomialNumerator count : ℝ) =
      2 * ∑ i ∈ Finset.range 8,
        (((45045 / (2 * i + 1) : Nat) : Nat) : ℝ) *
          ((count : ℝ) - 137438953472) ^ (2 * i + 1) *
          ((count : ℝ) + 137438953472) ^ (14 - 2 * i) := by
  simp only [polynomialNumerator, Int.cast_mul, Int.cast_sum,
    Int.cast_pow, Int.cast_natCast, Int.cast_sub, Int.cast_add]
  norm_num1
  rfl

private theorem cast_denominator (count : Nat) :
    (polynomialDenominator count : ℝ) =
      45045 * ((count : ℝ) + 137438953472) ^ 15 := by
  simp [polynomialDenominator]

theorem rational_polynomial_eq (count : Nat) :
    (polynomialNumerator count : ℝ) /
      (polynomialDenominator count : ℝ) =
        centeredLogPolynomial count 137438953472 8 := by
  rw [cast_numerator, cast_denominator]
  unfold centeredLogPolynomial
  exact common_denominator_identity
    ((count : ℝ) - 137438953472)
    ((count : ℝ) + 137438953472)
    (by positivity)

theorem denominator_positive (count : Nat) :
    0 < polynomialDenominator count := by
  unfold polynomialDenominator
  positivity

theorem host_weight_eq_model (count : Nat) :
    hostWeight count = RC4ReferenceFixedWeight.weight count := by
  have hden := denominator_positive count
  have hdiv :
      (polynomialNumerator count * 2 ^ 96) / polynomialDenominator count =
        ⌊(((polynomialNumerator count * 2 ^ 96 : Int) : ℝ) /
          (polynomialDenominator count : ℝ))⌋ := by
    rw [Int.floor_div_cast_of_nonneg (le_of_lt hden)]
    simp only [Int.floor_intCast]
  change (polynomialNumerator count * 2 ^ 96) /
      polynomialDenominator count =
    ⌊((2 : ℝ) ^ 96) *
      centeredLogPolynomial count 137438953472 8⌋
  rw [hdiv]
  congr 1
  push_cast
  rw [← rational_polynomial_eq]
  norm_num only [Nat.reducePow]
  ring

def hostScore (counts : Fin 256 → Nat) (referenceCount : Fin 256 → Nat)
    (candidate : Fin 256) : Int :=
  ∑ value : Fin 256,
    (counts (value ^^^ candidate) : Int) * hostWeight (referenceCount value)

theorem host_score_shift (counts referenceCount : Fin 256 → Nat)
    (plaintext candidate : Fin 256) :
    hostScore (RC4Likelihood.shifted counts plaintext) referenceCount candidate =
      hostScore counts referenceCount (candidate ^^^ plaintext) := by
  simp only [hostScore, RC4Likelihood.shifted,
    Fin.xor_assoc (by decide : 256 = 2 ^ 8)]

theorem host_score_eq_model (counts : Fin 256 → Nat)
    (referenceCount : Fin 256 → Nat) (candidate : Fin 256) :
    hostScore counts referenceCount candidate =
      ∑ value : Fin 256,
        (counts (value ^^^ candidate) : Int) *
          RC4ReferenceFixedWeight.weight (referenceCount value) := by
  simp only [hostScore, host_weight_eq_model]

theorem host_score_scaled (counts : Fin 256 → Nat)
    (referenceCount : Fin 256 → Nat) (candidate : Fin 256) :
    (hostScore counts referenceCount candidate : ℝ) / (2 : ℝ) ^ 96 =
      RC4Likelihood.score counts
        (fun value => (RC4ReferenceFixedWeight.weight
          (referenceCount value) : ℝ) / (2 : ℝ) ^ 96) candidate := by
  rw [host_score_eq_model]
  simp only [Int.cast_sum, Int.cast_mul, Int.cast_natCast,
    RC4Likelihood.score, Finset.sum_div]
  congr 1
  ext value
  ring

theorem ideal_winner_of_integer_margin
    (counts : Fin 256 → Nat) (referenceCount : Fin 256 → Nat)
    (ideal : Fin 256 → ℝ) (n : Nat) (selected : Fin 256)
    (total : (∑ value : Fin 256, counts value) = n)
    (binError : ∀ value : Fin 256,
      |ideal value -
        (RC4ReferenceFixedWeight.weight (referenceCount value) : ℝ) /
          (2 : ℝ) ^ 96| ≤ RC4ReferenceScoreCertified.epsilon)
    (margin : ∀ candidate ≠ selected,
      hostScore counts referenceCount candidate + 2 * (n : Int) * 8193 <
        hostScore counts referenceCount selected) :
    RC4Likelihood.winner counts ideal = selected := by
  apply RC4ReferenceScoreError.winner_of_checked_margin counts ideal
    (fun value => (RC4ReferenceFixedWeight.weight
      (referenceCount value) : ℝ) / (2 : ℝ) ^ 96)
    n RC4ReferenceScoreCertified.epsilon selected total binError
  intro candidate hne
  have hr : (hostScore counts referenceCount candidate : ℝ) +
      2 * (n : ℝ) * 8193 <
        (hostScore counts referenceCount selected : ℝ) := by
    exact_mod_cast margin candidate hne
  have hs : 0 < (2 : ℝ) ^ 96 := by positivity
  have he : (2 : ℝ) ^ 96 * RC4ReferenceScoreCertified.epsilon =
      8193 := by norm_num [RC4ReferenceScoreCertified.epsilon]
  rw [← host_score_scaled counts referenceCount candidate,
      ← host_score_scaled counts referenceCount selected]
  apply (lt_div_iff₀ hs).mpr
  calc
    ((hostScore counts referenceCount candidate : ℝ) / (2 : ℝ) ^ 96 +
        2 * (n : ℝ) * RC4ReferenceScoreCertified.epsilon) *
        (2 : ℝ) ^ 96 =
      (hostScore counts referenceCount candidate : ℝ) +
        2 * (n : ℝ) * 8193 := by rw [← he]; field_simp
    _ < _ := hr

end Cryptopals.RC4ReferenceIntegerModel
