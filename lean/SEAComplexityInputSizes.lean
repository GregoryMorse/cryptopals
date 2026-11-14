import CurveArithmeticSizeProfile
import CurveArithmeticSubstitutionModel

set_option autoImplicit false
set_option Elab.async false

/-! Canonical SEA input radii. Supplied matching values retain both their
numeric nonnegative part and their raw signed bit width. Public settings
are fixed or explicitly growth-bounded, never inferred from a run. -/
namespace Cryptopals.SEAComplexityInputSizes

open CurveArithmeticSizeProfile

theorem canonical_supplied_radius (p : Nat) (a b value : Int) (verification rounds cap : Nat)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size) :
    radius p a b (some value) verification rounds cap =
      2*p.size+verification+value.toNat+value.natAbs.size+rounds+cap+5 := by
  unfold radius original Sizes.radius
  rw [signed_height_canonical p a b left right]
  simp only [matchingValue,Option.getD_some,rawWidth,Option.map_some]
  omega

theorem canonical_default_radius_bound (p : Nat) (a b : Int) (verification rounds cap v r c : Nat)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size)
    (checks : verification ≤ v) (admission : rounds ≤ r) (sampler : cap ≤ c) :
    radius p a b none verification rounds cap ≤ (v+r+c+5)*(p.size+1)^2 :=
  (canonical_default_polynomial p a b verification rounds cap left right).trans
    (Nat.mul_le_mul_right _ (by omega))

theorem canonical_supplied_radius_bound (p : Nat) (a b value : Int)
    (verification rounds cap matching rawWidth settings exponent : Nat)
    (positive : 1 ≤ exponent)
    (left : a.natAbs.size ≤ p.size) (right : b.natAbs.size ≤ p.size)
    (effective : value.toNat ≤ matching*(p.size+1)^exponent)
    (raw : value.natAbs.size ≤ rawWidth*(p.size+1)^exponent)
    (settingsBound : verification+rounds+cap ≤ settings*(p.size+1)^exponent) :
    radius p a b (some value) verification rounds cap ≤
      (matching+rawWidth+settings+7)*(p.size+1)^exponent := by
  rw [canonical_supplied_radius p a b value verification rounds cap left right]
  have base := CurveArithmeticPowerModel.power_degree_mono p.size 1 exponent positive
  simp only [pow_one] at base
  have unit := CurveArithmeticSubstitutionModel.one_le_power p.size exponent
  nlinarith

end Cryptopals.SEAComplexityInputSizes
