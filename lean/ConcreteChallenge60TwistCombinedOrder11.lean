import ConcreteChallenge60TwistProjectionCombined

/-! A bounded-memory Mathlib scalar certificate excluding a proper divisor
    of the published combined twist order. -/
namespace Cryptopals.ConcreteChallenge60TwistCombinedOrder11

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
  exact .some 189752985907227629420343864585521160119
    9500537733941923617216013728117163390
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    2 • combinedProjected = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 129901907305483456236715613120897970855
    957930101388594924924538321354371776
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 52356 • combinedProjected = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 223017221795534735940400046551727291519
    184678452533281911943327698504345570140
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 18417 • combinedProjected = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 102034151103895879300574696851708902334
    171388386851928799595787141663760613896
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 19096 • combinedProjected = checkpoint4 := by
  decide +kernel

private def checkpoint5 : Twist.Point := by
  exact .some 135743166431409302488825057388212562250
    135231548259107731985180815074588783747
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 58087 • combinedProjected = checkpoint5 := by
  decide +kernel

def endpoint : Twist.Point := by
  exact .some 211776138007406193783875808060206919646
    44012845340580281012880178963382016689
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage6 :
    65536 • checkpoint5 + 64119 • combinedProjected = endpoint := by
  decide +kernel

theorem exponent_relation :
    (37220200115549684379403037 / 11 : Nat) • combinedProjected =
      endpoint := by
  have prefix1 : 2 • combinedProjected = checkpoint1 := by
    exact stage1
  have prefix2 : 183428 • combinedProjected = checkpoint2 := by
    have split : 183428 = 65536 * 2 + 52356 := by decide
    rw [split, Nat.mul_comm 65536 2, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 12021155825 • combinedProjected = checkpoint3 := by
    have split : 12021155825 = 65536 * 183428 + 18417 := by decide
    rw [split, Nat.mul_comm 65536 183428, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 787818468166296 • combinedProjected = checkpoint4 := by
    have split : 787818468166296 = 65536 * 12021155825 + 19096 := by decide
    rw [split, Nat.mul_comm 65536 12021155825, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 51630471129746432743 • combinedProjected = checkpoint5 := by
    have split : 51630471129746432743 = 65536 * 787818468166296 + 58087 := by decide
    rw [split, Nat.mul_comm 65536 787818468166296, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  have prefix6 : 3383654555959062216309367 • combinedProjected = endpoint := by
    have split : 3383654555959062216309367 = 65536 * 51630471129746432743 + 64119 := by decide
    rw [split, Nat.mul_comm 65536 51630471129746432743, add_nsmul, mul_nsmul, prefix5]
    exact stage6
  simpa only [show 37220200115549684379403037 / 11 = 3383654555959062216309367 by decide]
    using prefix6

theorem exponent_nonzero :
    (37220200115549684379403037 / 11 : Nat) • combinedProjected ≠ 0 := by
  rw [exponent_relation]
  decide +kernel

theorem endpoint_coordinate_nonzero :
    (groupU (178 : F) 2 endpoint).getD 0 ≠ 0 := by
  decide +kernel

end Cryptopals.ConcreteChallenge60TwistCombinedOrder11
