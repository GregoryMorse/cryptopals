import SchoofPrimeProductAnalytic

set_option autoImplicit false
set_option Elab.async false

/-! A smaller unconditional Chebyshev threshold for actual auxiliary
allocation bounds. The weaker density constant permits padding 16384;
it does not change the source selector or assume a prime-density law. -/
namespace Cryptopals.CurveAuxiliarySharpAnalytic

open SchoofPrimeProductAnalytic (log_two_bounds)

theorem log_base : Real.log 16384 = 14*Real.log 2 := by
  rw [show (16384 : ℝ) = 2^14 by norm_num,Real.log_pow]
  norm_num

theorem log_sqrt_bound (value : ℝ) (large : 16384 ≤ value) : Real.log value ≤ Real.sqrt value/8 := by
  have basePositive : (0 : ℝ) < 16384 := by norm_num
  have baseLog : 2 ≤ Real.log 16384 := by rw [log_base]; linarith [log_two_bounds.1]
  have expBound : Real.exp 2 ≤ 16384 := (Real.le_log_iff_exp_le basePositive).mp baseLog
  have compared := Real.log_div_sqrt_antitoneOn expBound (expBound.trans large) large
  dsimp only at compared
  have root : Real.sqrt (16384 : ℝ) = 128 := by norm_num
  rw [root,log_base] at compared
  have ratio : Real.log value/Real.sqrt value ≤ 1/8 := by linarith [log_two_bounds.2]
  have positive : 0 < Real.sqrt value := Real.sqrt_pos.mpr (by linarith)
  have multiplied := (div_le_iff₀ positive).mp ratio
  linarith

theorem log_succ_bound (value : ℝ) (large : 16384 ≤ value) : Real.log (value+1) ≤ value/8 := by
  have positive : 0 < value := by linarith
  have compared := Real.log_le_log (show 0 < value+1 by linarith) (show value+1 ≤ 2*value by linarith)
  rw [Real.log_mul (by norm_num : (2 : ℝ) ≠ 0) positive.ne'] at compared
  have root : Real.sqrt value ≤ value/2 := (Real.sqrt_le_iff).mpr ⟨by linarith,by nlinarith⟩
  linarith [log_sqrt_bound value large,log_two_bounds.2]

theorem theta_linear (value : Nat) (large : 16384 ≤ value) : (value : ℝ)/8 ≤ Chebyshev.theta value := by
  have castLarge : (16384 : ℝ) ≤ value := by exact_mod_cast large
  have positive : (0 : ℝ) ≤ value := by positivity
  have rootSquare := Real.sq_sqrt positive
  have logarithm := log_sqrt_bound value castLarge
  have product := mul_le_mul_of_nonneg_left logarithm (show 0 ≤ 2*Real.sqrt (value : ℝ) by positivity)
  have half := mul_le_mul_of_nonneg_left log_two_bounds.1 positive
  have successor := log_succ_bound value castLarge
  have chebyshev := Chebyshev.theta_ge value
  nlinarith

end Cryptopals.CurveAuxiliarySharpAnalytic
