import ConcreteChallenge60TwistProjectionCombined

/-! A bounded-memory Mathlib scalar certificate excluding a proper divisor
    of the published combined twist order. -/
namespace Cryptopals.ConcreteChallenge60TwistCombinedOrder105143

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
  exact .some 224954391320631751895049279144506435738
    29390490471028244342588543289490988567
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    19 • combinedProjected = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 151466658234701743114325800062457392776
    73254226663665518957176380983278729105
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 12462 • combinedProjected = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 31780393170144647349052871613375062113
    134924587886167110669814833992038946717
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 25368 • combinedProjected = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 219418456190047664504169371209703857790
    3384286912888169763590251888396021601
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 38042 • combinedProjected = checkpoint4 := by
  decide +kernel

def endpoint : Twist.Point := by
  exact .some 148113263798403324294044886697516367736
    155961881704064785458005753785167007098
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 36043 • combinedProjected = endpoint := by
  decide +kernel

theorem exponent_relation :
    (37220200115549684379403037 / 105143 : Nat) • combinedProjected =
      endpoint := by
  have prefix1 : 19 • combinedProjected = checkpoint1 := by
    exact stage1
  have prefix2 : 1257646 • combinedProjected = checkpoint2 := by
    have split : 1257646 = 65536 * 19 + 12462 := by decide
    rw [split, Nat.mul_comm 65536 19, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 82421113624 • combinedProjected = checkpoint3 := by
    have split : 82421113624 = 65536 * 1257646 + 25368 := by decide
    rw [split, Nat.mul_comm 65536 1257646, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 5401550102500506 • combinedProjected = checkpoint4 := by
    have split : 5401550102500506 = 65536 * 82421113624 + 38042 := by decide
    rw [split, Nat.mul_comm 65536 82421113624, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 353995987517473197259 • combinedProjected = endpoint := by
    have split : 353995987517473197259 = 65536 * 5401550102500506 + 36043 := by decide
    rw [split, Nat.mul_comm 65536 5401550102500506, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  simpa only [show 37220200115549684379403037 / 105143 = 353995987517473197259 by decide]
    using prefix5

theorem exponent_nonzero :
    (37220200115549684379403037 / 105143 : Nat) • combinedProjected ≠ 0 := by
  rw [exponent_relation]
  decide +kernel

theorem endpoint_coordinate_nonzero :
    (groupU (178 : F) 2 endpoint).getD 0 ≠ 0 := by
  decide +kernel

end Cryptopals.ConcreteChallenge60TwistCombinedOrder105143
