import SchoofPrimeProductFinite
import Mathlib.Data.Nat.Size
import Mathlib.Data.Nat.Sqrt

set_option autoImplicit false
set_option Elab.async false

/-! An unconditional original-field-bit bound for the actual auxiliary
prime selector. A fixed padding removes small analytic exceptions. The
bound is linear in field bit size and supports both stopping targets. -/
namespace Cryptopals.SchoofPrimeProductBound

open SchoofPrimeProductFinite SchoofPrimeProductAnalytic

def bound (field : Nat) : Nat := 65536+16*field.size

theorem threshold (field : Nat) : 65536 ≤ bound field := by unfold bound; omega

theorem log_field (field : Nat) (positive : 0 < field) : Real.log (field : ℝ) ≤ field.size := by
  have castPositive : (0 : ℝ) < field := by exact_mod_cast positive
  have below : (field : ℝ) < (2 : ℝ)^field.size := by exact_mod_cast Nat.lt_size_self field
  have logarithm := Real.log_lt_log castPositive below
  rw [Real.log_pow] at logarithm
  have compared := mul_le_mul_of_nonneg_left log_two_bounds.2 (show (0 : ℝ) ≤ field.size by positivity)
  linarith

theorem log_eight_field (field : Nat) (positive : 0 < field) :
    Real.log (8*(field : ℝ)) ≤ (field.size : ℝ)+3 := by
  have castPositive : (0 : ℝ) < field := by exact_mod_cast positive
  have eight : Real.log 8 = 3*Real.log 2 := by
    rw [show (8 : ℝ) = 2^3 by norm_num, Real.log_pow]
    norm_num
  rw [Real.log_mul (by norm_num) castPositive.ne', eight]
  linarith [log_field field positive, log_two_bounds.2]

theorem product_wide_at (scale field : Nat) (large : 3 ≤ field) (within : field ≤ scale) :
    8*scale < product (bound scale) field := by
  have fieldPositive : 0 < field := by omega
  have scalePositive : 0 < scale := by omega
  have linear := theta_linear (bound scale) (threshold scale)
  have compared := log_comparison (bound scale) field large
  have fieldLog : Real.log (field : ℝ) ≤ scale.size :=
    (log_field field fieldPositive).trans (by exact_mod_cast Nat.size_le_size within)
  have eightLog := log_eight_field scale scalePositive
  have twoLog := log_two_bounds.2
  have sizeNonnegative : (0 : ℝ) ≤ scale.size := by positivity
  have scalar : (bound scale : ℝ) = 65536+16*(scale.size : ℝ) := by
    simp only [bound, Nat.cast_add, Nat.cast_mul, Nat.cast_ofNat]
  by_contra notWide
  have natural : product (bound scale) field ≤ 8*scale := by omega
  have casted : (product (bound scale) field : ℝ) ≤ 8*(scale : ℝ) := by exact_mod_cast natural
  have logarithm := Real.log_le_log
    (show (0 : ℝ) < product (bound scale) field by exact_mod_cast product_positive (bound scale) field) casted
  nlinarith

theorem product_wide (field : Nat) (large : 3 ≤ field) : 8*field < product (bound field) field :=
  product_wide_at field field large (Nat.le_refl _)

theorem stopping_targets (field : Nat) (large : 3 ≤ field) :
    2*(2*field.sqrt+2) < product (bound field) field ∧ 2*field < product (bound field) field := by
  have width := product_wide field large
  have root := Nat.sqrt_le_self field
  omega

theorem generic_stopping_target (field target : Nat) (large : 3 ≤ field) :
    2*target < product (bound (max field (target+1))) field := by
  have width := product_wide_at (max field (target+1)) field large (Nat.le_max_left _ _)
  have targetBound := Nat.le_max_right field (target+1)
  omega

theorem int32_search_domain (field : Nat) (bits : field.size ≤ 33550335) : 4*bound field ≤ 2147483647 := by
  unfold bound
  omega

end Cryptopals.SchoofPrimeProductBound
