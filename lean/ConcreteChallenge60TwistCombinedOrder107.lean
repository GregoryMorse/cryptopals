import ConcreteChallenge60TwistProjectionCombined

/-! A bounded-memory Mathlib scalar certificate excluding a proper divisor
    of the published combined twist order. -/
namespace Cryptopals.ConcreteChallenge60TwistCombinedOrder107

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
  exact .some 35316616631231913544335390652735123071
    144272717041513350302766210645906641452
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    18857 • combinedProjected = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 10602002930073905161633722363235502086
    227685730084627616644326338559735372799
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 7405 • combinedProjected = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 62541618318930809047558416891979445405
    88001470450390044671185346262686822955
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 48512 • combinedProjected = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 106028868343923354097735050554992926396
    51857466214487256973816974944077513905
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 10871 • combinedProjected = checkpoint4 := by
  decide +kernel

def endpoint : Twist.Point := by
  exact .some 176993516216258705272622786105977626302
    90317067645429792790996721688825493561
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 35991 • combinedProjected = endpoint := by
  decide +kernel

theorem exponent_relation :
    (37220200115549684379403037 / 107 : Nat) • combinedProjected =
      endpoint := by
  have prefix1 : 18857 • combinedProjected = checkpoint1 := by
    exact stage1
  have prefix2 : 1235819757 • combinedProjected = checkpoint2 := by
    have split : 1235819757 = 65536 * 18857 + 7405 := by decide
    rw [split, Nat.mul_comm 65536 18857, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 80990683643264 • combinedProjected = checkpoint3 := by
    have split : 80990683643264 = 65536 * 1235819757 + 48512 := by decide
    rw [split, Nat.mul_comm 65536 1235819757, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 5307805443244960375 • combinedProjected = checkpoint4 := by
    have split : 5307805443244960375 = 65536 * 80990683643264 + 10871 := by decide
    rw [split, Nat.mul_comm 65536 80990683643264, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 347852337528501723171991 • combinedProjected = endpoint := by
    have split : 347852337528501723171991 = 65536 * 5307805443244960375 + 35991 := by decide
    rw [split, Nat.mul_comm 65536 5307805443244960375, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  simpa only [show 37220200115549684379403037 / 107 = 347852337528501723171991 by decide]
    using prefix5

theorem exponent_nonzero :
    (37220200115549684379403037 / 107 : Nat) • combinedProjected ≠ 0 := by
  rw [exponent_relation]
  decide +kernel

theorem endpoint_coordinate_nonzero :
    (groupU (178 : F) 2 endpoint).getD 0 ≠ 0 := by
  decide +kernel

end Cryptopals.ConcreteChallenge60TwistCombinedOrder107
