import Mathlib.NumberTheory.Chebyshev
import Mathlib.Analysis.SpecialFunctions.Log.Monotone
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! An explicit conservative linear Chebyshev bound. The padded selector
threshold is always at least 65536, so no unbounded small-range numerical
search or unproved prime-density assumption is needed. -/
namespace Cryptopals.SchoofPrimeProductAnalytic

theorem log_two_bounds : (1 : ℝ)/2 ≤ Real.log 2 ∧ Real.log 2 ≤ 1 := by
  have lower := Real.one_sub_inv_le_log_of_pos (show (0 : ℝ) < 2 by norm_num)
  have upper := Real.log_le_sub_one_of_pos (show (0 : ℝ) < 2 by norm_num)
  constructor <;> norm_num at lower upper ⊢ <;> linarith

theorem log_base : Real.log 65536 = 16*Real.log 2 := by
  rw [show (65536 : ℝ) = 2^16 by norm_num, Real.log_pow]
  norm_num

theorem log_sqrt_bound (value : ℝ) (large : 65536 ≤ value) : Real.log value ≤ Real.sqrt value/16 := by
  have basePositive : (0 : ℝ) < 65536 := by norm_num
  have baseLog : 2 ≤ Real.log 65536 := by rw [log_base]; linarith [log_two_bounds.1]
  have expBound : Real.exp 2 ≤ 65536 := (Real.le_log_iff_exp_le basePositive).mp baseLog
  have compared := Real.log_div_sqrt_antitoneOn expBound (expBound.trans large) large
  dsimp only at compared
  have root : Real.sqrt (65536 : ℝ) = 256 := by norm_num
  rw [root, log_base] at compared
  have ratio : Real.log value/Real.sqrt value ≤ 1/16 := by linarith [log_two_bounds.2]
  have rootPositive : 0 < Real.sqrt value := Real.sqrt_pos.mpr (by linarith)
  have multiplied := (div_le_iff₀ rootPositive).mp ratio
  linarith

theorem log_succ_bound (value : ℝ) (large : 65536 ≤ value) : Real.log (value+1) ≤ value/8 := by
  have positive : 0 < value := by linarith
  have compared := Real.log_le_log (show 0 < value+1 by linarith) (show value+1 ≤ 2*value by linarith)
  rw [Real.log_mul (by norm_num : (2 : ℝ) ≠ 0) positive.ne'] at compared
  have rootSmall : Real.sqrt value ≤ value := (Real.sqrt_le_iff).mpr ⟨by linarith, by nlinarith⟩
  linarith [log_sqrt_bound value large, log_two_bounds.2]

theorem theta_linear (value : Nat) (large : 65536 ≤ value) : (value : ℝ)/4 ≤ Chebyshev.theta value := by
  have castLarge : (65536 : ℝ) ≤ value := by exact_mod_cast large
  have positive : (0 : ℝ) ≤ value := by positivity
  have rootNonnegative := Real.sqrt_nonneg (value : ℝ)
  have rootSquare := Real.sq_sqrt positive
  have logarithm := log_sqrt_bound value castLarge
  have product := mul_le_mul_of_nonneg_left logarithm (show 0 ≤ 2*Real.sqrt (value : ℝ) by positivity)
  have half := mul_le_mul_of_nonneg_left log_two_bounds.1 positive
  have successor := log_succ_bound value castLarge
  have chebyshev := Chebyshev.theta_ge value
  nlinarith

end Cryptopals.SchoofPrimeProductAnalytic
