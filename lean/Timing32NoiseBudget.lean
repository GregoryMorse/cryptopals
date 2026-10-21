import RC4BernoulliTailBudget

/-! Arithmetic for a possible 1,025-pair Challenge 32 noise model.
This proves only the numerical tail budget. Independence, the one-sample law,
the median tail theorem, and source configuration remain separate obligations. -/
namespace Cryptopals.NoisyTimingBudget

noncomputable def oneSidedTail : ℝ :=
  (325 / 361 : ℝ) * (15133251 / 64016001) + 18 / 361

theorem one_sided_tail_exact :
    oneSidedTail = (289075933 / 1100465541 : ℝ) := by
  norm_num [oneSidedTail]

theorem one_sided_tail_lt_27_percent : oneSidedTail < (27 / 100 : ℝ) := by
  rw [one_sided_tail_exact]
  norm_num

theorem median_exponent_at_least_105 :
    (105 : ℝ) ≤ 2 * 1025 * (1 / 2 - 27 / 100 : ℝ) ^ 2 := by
  norm_num

theorem candidate_union_envelope_128 :
    (10240 : ℝ) * Real.exp
      (-(2 * 1025 * (1 / 2 - 27 / 100 : ℝ) ^ 2)) ≤
      (1 / 2 : ℝ) ^ 128 := by
  have power : Real.exp (-(105 : ℝ)) = Real.exp (-1) ^ (105 : Nat) := by
    simpa using Real.exp_nat_mul (-1) 105
  have expBound : Real.exp
      (-(2 * 1025 * (1 / 2 - 27 / 100 : ℝ) ^ 2)) ≤
      Real.exp (-(105 : ℝ)) := by
    apply Real.exp_le_exp.mpr
    have h := median_exponent_at_least_105
    linarith
  calc
    (10240 : ℝ) * Real.exp
        (-(2 * 1025 * (1 / 2 - 27 / 100 : ℝ) ^ 2)) ≤
        10240 * Real.exp (-(105 : ℝ)) := by gcongr
    _ = 10240 * Real.exp (-1) ^ (105 : Nat) := by rw [power]
    _ ≤ 10240 * (3 / 8 : ℝ) ^ (105 : Nat) := by
      gcongr
      exact Cryptopals.RC4BernoulliTailBudget.exp_neg_one_le_three_eighths
    _ ≤ (1 / 2 : ℝ) ^ 128 := by norm_num

end Cryptopals.NoisyTimingBudget
