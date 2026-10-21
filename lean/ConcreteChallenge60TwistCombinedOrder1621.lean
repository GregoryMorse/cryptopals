import ConcreteChallenge60TwistProjectionCombined

/-! A bounded-memory Mathlib scalar certificate excluding a proper divisor
    of the published combined twist order. -/
namespace Cryptopals.ConcreteChallenge60TwistCombinedOrder1621

open Cryptopals.ConcreteCurve
open Cryptopals.QuadraticTwistCount
open Cryptopals.QuadraticTwistLadder
open Cryptopals.QuadraticTwistProjective
open Cryptopals.ConcreteChallenge60TwistProjectionCombined

private abbrev Twist := shortCurve (shortA (178 : F) * 2 ^ 2)
  (shortB (178 : F) * 2 ^ 3)

set_option maxRecDepth 100000
set_option maxHeartbeats 0

private def checkpoint1 : Twist.Point := by
  exact .some 104947720551728593637404269294120640763
    191448740440041503578377745082513206110
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    1244 • combinedProjected = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 212891590313310369904596999446191286539
    61186077351920083614482352650030467069
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 47993 • combinedProjected = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 100061295439516379939257473811675555770
    232767432198854012877931899660816615864
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 22689 • combinedProjected = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 10715989774371703907652838677566218577
    190311693645269375957385403506250611696
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 11512 • combinedProjected = checkpoint4 := by
  decide +kernel

def endpoint : Twist.Point := by
  exact .some 193263725549918169573070807614398575946
    72926204182873997429167011468050152848
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 16809 • combinedProjected = endpoint := by
  decide +kernel

theorem exponent_relation :
    (37220200115549684379403037 / 1621 : Nat) • combinedProjected =
      endpoint := by
  have prefix1 : 1244 • combinedProjected = checkpoint1 := by
    exact stage1
  have prefix2 : 81574777 • combinedProjected = checkpoint2 := by
    have split : 81574777 = 65536 * 1244 + 47993 := by decide
    rw [split, Nat.mul_comm 65536 1244, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 5346084608161 • combinedProjected = checkpoint3 := by
    have split : 5346084608161 = 65536 * 81574777 + 22689 := by decide
    rw [split, Nat.mul_comm 65536 81574777, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 350361000880450808 • combinedProjected = checkpoint4 := by
    have split : 350361000880450808 = 65536 * 5346084608161 + 11512 := by decide
    rw [split, Nat.mul_comm 65536 5346084608161, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 22961258553701224169897 • combinedProjected = endpoint := by
    have split : 22961258553701224169897 = 65536 * 350361000880450808 + 16809 := by decide
    rw [split, Nat.mul_comm 65536 350361000880450808, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  simpa only [show 37220200115549684379403037 / 1621 = 22961258553701224169897 by decide]
    using prefix5

theorem exponent_nonzero :
    (37220200115549684379403037 / 1621 : Nat) • combinedProjected ≠ 0 := by
  rw [exponent_relation]
  decide +kernel

theorem endpoint_coordinate_nonzero :
    (groupU (178 : F) 2 endpoint).getD 0 ≠ 0 := by
  decide +kernel

end Cryptopals.ConcreteChallenge60TwistCombinedOrder1621
