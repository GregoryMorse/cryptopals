import Mathlib.Analysis.SpecialFunctions.Log.Deriv
import Mathlib.Tactic

/-! A rational polynomial for centered log weights. This isolates the
    numerical proof obligation from RC4 sampling and distribution claims. -/
namespace Cryptopals.RC4LogApprox

noncomputable def centeredLogPolynomial (a b : ℝ) (terms : Nat) : ℝ :=
  let x := (a - b) / (a + b)
  2 * ∑ i ∈ Finset.range terms, x ^ (2 * i + 1) / (2 * i + 1)

theorem centered_log_polynomial_error (a b : ℝ)
    (ha : 0 < a) (hb : 0 < b) (terms : Nat) :
    let x := (a - b) / (a + b)
    |Real.log (a / b) - centeredLogPolynomial a b terms| ≤
      2 * |x| ^ (2 * terms + 1) / (1 - x ^ 2) := by
  intro x
  have hab : 0 < a + b := by linarith
  have hx : |x| < 1 := by
    apply abs_lt.mpr
    constructor
    · apply (lt_div_iff₀ hab).mpr
      linarith
    · apply (div_lt_iff₀ hab).mpr
      linarith
  have ratio : (1 + x) / (1 - x) = a / b := by
    dsimp [x]
    field_simp [ne_of_gt hb, ne_of_gt hab]
    ring
  have h := Real.sum_range_sub_log_div_le hx terms
  rw [ratio] at h
  have heq :
      |Real.log (a / b) - centeredLogPolynomial a b terms| =
        2 * |(1 / 2 : ℝ) * Real.log (a / b) -
          ∑ i ∈ Finset.range terms, x ^ (2 * i + 1) / (2 * i + 1)| := by
    change |Real.log (a / b) -
        2 * ∑ i ∈ Finset.range terms, x ^ (2 * i + 1) / (2 * i + 1)| =
      2 * |(1 / 2 : ℝ) * Real.log (a / b) -
        ∑ i ∈ Finset.range terms, x ^ (2 * i + 1) / (2 * i + 1)|
    calc
      _ = |2 * ((1 / 2 : ℝ) * Real.log (a / b) -
          ∑ i ∈ Finset.range terms, x ^ (2 * i + 1) / (2 * i + 1))| := by
        congr 1
        ring
      _ = _ := by rw [abs_mul, abs_of_pos (by norm_num : (0 : ℝ) < 2)]
  rw [heq]
  calc
    _ ≤ 2 * (|x| ^ (2 * terms + 1) / (1 - x ^ 2)) :=
      mul_le_mul_of_nonneg_left h (by norm_num)
    _ = _ := by ring

end Cryptopals.RC4LogApprox
