import RC4Affinity

/-! A quantitative separation bound from one non-invariant XOR pair.
    This theorem is distribution-agnostic; applying it to RC4 requires
    independently established bounds on the actual uniform-key law. -/
namespace Cryptopals.RC4AffinityGap

open Cryptopals.RC4Affinity

private theorem sqrt_pair_gap {a b M : ℝ}
    (ha : 0 ≤ a) (hb : 0 ≤ b)
    (aM : a ≤ M) (bM : b ≤ M) :
    (a - b) ^ 2 ≤ 4 * M * (Real.sqrt a - Real.sqrt b) ^ 2 := by
  have sa := Real.sq_sqrt ha
  have sb := Real.sq_sqrt hb
  have s_nonneg := sq_nonneg (Real.sqrt a - Real.sqrt b)
  have sum_sq : (Real.sqrt a + Real.sqrt b) ^ 2 ≤ 4 * M := by
    have := sq_nonneg (Real.sqrt a - Real.sqrt b)
    nlinarith
  have prod := mul_le_mul_of_nonneg_right sum_sq s_nonneg
  nlinarith [prod]

theorem affinity_gap_of_witness
    (p : Byte → ℝ) (nonnegative : ∀ value, 0 ≤ p value)
    (normalized : (∑ value : Byte, p value) = 1)
    (delta value : Byte) (M : ℝ) (positive : 0 < M)
    (bounded : ∀ byte, p byte ≤ M) :
    (p value - p (value ^^^ delta)) ^ 2 ≤
      8 * M * (1 - affinity p delta) := by
  let deficit : Byte → ℝ := fun byte =>
    (p byte + p (byte ^^^ delta)) / 2 -
      Real.sqrt (p byte * p (byte ^^^ delta))
  have nonnegative_deficit (byte : Byte) : 0 ≤ deficit byte := by
    dsimp [deficit]
    exact sub_nonneg.mpr (by
      apply Real.sqrt_le_iff.mpr
      constructor
      · have ha := nonnegative byte
        have hb := nonnegative (byte ^^^ delta)
        nlinarith
      · nlinarith [sq_nonneg (p byte - p (byte ^^^ delta))])
  have sum_deficit : (∑ byte : Byte, deficit byte) =
      1 - affinity p delta := by
    simp only [deficit, Finset.sum_sub_distrib, ← Finset.sum_div,
      Finset.sum_add_distrib, sum_shift, normalized, affinity]
    ring
  have point_le := Finset.single_le_sum
    (fun byte _ => nonnegative_deficit byte) (Finset.mem_univ value)
  have pair :
      2 * deficit value =
        (Real.sqrt (p value) - Real.sqrt (p (value ^^^ delta))) ^ 2 := by
    dsimp [deficit]
    rw [Real.sqrt_mul (nonnegative value)]
    nlinarith [Real.sq_sqrt (nonnegative value),
      Real.sq_sqrt (nonnegative (value ^^^ delta))]
  have gap := sqrt_pair_gap (nonnegative value)
    (nonnegative (value ^^^ delta))
    (bounded value) (bounded (value ^^^ delta))
  rw [← pair] at gap
  rw [sum_deficit] at point_le
  nlinarith

theorem affinity_gap_of_pair
    (p : Byte → ℝ) (nonnegative : ∀ value, 0 ≤ p value)
    (normalized : (∑ value : Byte, p value) = 1)
    (delta value : Byte) (distinct : value ≠ value ^^^ delta)
    (M : ℝ) (positive : 0 < M) (bounded : ∀ byte, p byte ≤ M) :
    (p value - p (value ^^^ delta)) ^ 2 ≤
      4 * M * (1 - affinity p delta) := by
  let deficit : Byte → ℝ := fun byte =>
    (p byte + p (byte ^^^ delta)) / 2 -
      Real.sqrt (p byte * p (byte ^^^ delta))
  have nonnegative_deficit (byte : Byte) : 0 ≤ deficit byte := by
    dsimp [deficit]
    apply sub_nonneg.mpr
    apply Real.sqrt_le_iff.mpr
    constructor
    · have ha := nonnegative byte
      have hb := nonnegative (byte ^^^ delta)
      nlinarith
    · nlinarith [sq_nonneg (p byte - p (byte ^^^ delta))]
  have sum_deficit : (∑ byte : Byte, deficit byte) =
      1 - affinity p delta := by
    simp only [deficit, Finset.sum_sub_distrib, ← Finset.sum_div,
      Finset.sum_add_distrib, sum_shift, normalized, affinity]
    ring
  have involution : (value ^^^ delta) ^^^ delta = value := by
    rw [Fin.xor_assoc (by decide : 256 = 2 ^ 8), Fin.xor_self,
      Fin.xor_zero]
  have shifted_deficit : deficit (value ^^^ delta) = deficit value := by
    dsimp [deficit]
    rw [involution, add_comm, mul_comm]
  have pair_le : deficit value + deficit (value ^^^ delta) ≤
      ∑ byte : Byte, deficit byte := by
    have h := Finset.sum_le_sum_of_subset_of_nonneg
      (Finset.subset_univ ({value, value ^^^ delta} : Finset Byte))
      (fun byte _ _ => nonnegative_deficit byte)
    simpa [Finset.sum_insert, distinct] using h
  have pair :
      2 * deficit value =
        (Real.sqrt (p value) - Real.sqrt (p (value ^^^ delta))) ^ 2 := by
    dsimp [deficit]
    rw [Real.sqrt_mul (nonnegative value)]
    nlinarith [Real.sq_sqrt (nonnegative value),
      Real.sq_sqrt (nonnegative (value ^^^ delta))]
  have gap := sqrt_pair_gap (nonnegative value)
    (nonnegative (value ^^^ delta))
    (bounded value) (bounded (value ^^^ delta))
  rw [← pair] at gap
  rw [sum_deficit, shifted_deficit] at pair_le
  nlinarith

end Cryptopals.RC4AffinityGap
