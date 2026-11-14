import CurveAuxiliarySharpAnalytic
import SchoofPrimeProductBound

set_option autoImplicit false
set_option Elab.async false

/-! A sharper source-independent auxiliary envelope. It applies to the
same computed stopping prefixes; its smaller padding is needed for
nonvacuous native allocation estimates at the challenge field sizes. -/
namespace Cryptopals.CurveAuxiliarySharpProduct

open SchoofPrimeProductFinite
open SchoofPrimeProductAnalytic (log_two_bounds)

def bound (field : Nat) : Nat := 16384+16*field.size

theorem threshold (field : Nat) : 16384 ≤ bound field := by unfold bound; omega

theorem below_padded (field : Nat) : bound field ≤ SchoofPrimeProductBound.bound field := by
  unfold bound SchoofPrimeProductBound.bound
  omega

theorem product_wide_at (scale field : Nat) (large : 3 ≤ field) (within : field ≤ scale) :
    8*scale < product (bound scale) field := by
  have fieldPositive : 0 < field := by omega
  have scalePositive : 0 < scale := by omega
  have linear := CurveAuxiliarySharpAnalytic.theta_linear (bound scale) (threshold scale)
  have compared := log_comparison (bound scale) field large
  have fieldLog : Real.log (field : ℝ) ≤ scale.size :=
    (SchoofPrimeProductBound.log_field field fieldPositive).trans (by exact_mod_cast Nat.size_le_size within)
  have eightLog := SchoofPrimeProductBound.log_eight_field scale scalePositive
  have twoLog := log_two_bounds.2
  have scalar : (bound scale : ℝ) = 16384+16*(scale.size : ℝ) := by
    simp only [bound,Nat.cast_add,Nat.cast_mul,Nat.cast_ofNat]
  by_contra notWide
  have natural : product (bound scale) field ≤ 8*scale := by omega
  have casted : (product (bound scale) field : ℝ) ≤ 8*(scale : ℝ) := by exact_mod_cast natural
  have logarithm := Real.log_le_log
    (show (0 : ℝ) < product (bound scale) field by exact_mod_cast product_positive (bound scale) field) casted
  nlinarith

theorem product_wide (field : Nat) (large : 3 ≤ field) : 8*field < product (bound field) field :=
  product_wide_at field field large (Nat.le_refl _)

theorem target_wide (field target : Nat) (large : 3 ≤ field) (within : target ≤ 4*field) :
    2*target < product (bound field) field := by
  have product := product_wide field large
  omega

theorem search_room (field : Nat) (room : 4*SchoofPrimeProductBound.bound field ≤ 2147483647) :
    4*bound field ≤ 2147483647 := by
  have smaller := below_padded field
  omega

def allocation (field verification : Nat) : Nat := 4*bound field*(bound field+verification+2)

theorem allocation_supported (field verification : Nat) (bits : field.size ≤ 384) (terms : verification ≤ 512) :
    allocation field verification ≤ 2147483647 := by
  have level : bound field ≤ 22528 := by unfold bound; omega
  have precision : bound field+verification+2 ≤ 23042 := by omega
  have product := Nat.mul_le_mul (Nat.mul_le_mul_left 4 level) precision
  unfold allocation
  omega

theorem allocation_price (field verification : Nat) :
    allocation field verification = 4*(bound field*(bound field+verification+2)) := by unfold allocation; ring

theorem native_precision (field verification : Nat) (room : allocation field verification ≤ 2147483647) :
    bound field*(bound field+verification+2) ≤ 2147483647 := by
  rw [allocation_price] at room
  omega

end Cryptopals.CurveAuxiliarySharpProduct
