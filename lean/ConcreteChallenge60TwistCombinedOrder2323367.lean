import ConcreteChallenge60TwistProjectionCombined

/-! A bounded-memory Mathlib scalar certificate excluding a proper divisor
    of the published combined twist order. -/
namespace Cryptopals.ConcreteChallenge60TwistCombinedOrder2323367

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
  exact .some 7426440125864714579075646557993312662
    17341298012118044310521409071203837784
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    56914 • combinedProjected = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 172392816676094455926435857902064873745
    6007913224705881528650870677721229377
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 17055 • combinedProjected = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 40524254103255513066688845776632234502
    145405246609176362684949246429475765171
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 19076 • combinedProjected = checkpoint3 := by
  decide +kernel

def endpoint : Twist.Point := by
  exact .some 135211817043934594414467626555339212782
    169076755031449878005821476363263052715
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 64411 • combinedProjected = endpoint := by
  decide +kernel

theorem exponent_relation :
    (37220200115549684379403037 / 2323367 : Nat) • combinedProjected =
      endpoint := by
  have prefix1 : 56914 • combinedProjected = checkpoint1 := by
    exact stage1
  have prefix2 : 3729932959 • combinedProjected = checkpoint2 := by
    have split : 3729932959 = 65536 * 56914 + 17055 := by decide
    rw [split, Nat.mul_comm 65536 56914, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 244444886420100 • combinedProjected = checkpoint3 := by
    have split : 244444886420100 = 65536 * 3729932959 + 19076 := by decide
    rw [split, Nat.mul_comm 65536 3729932959, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 16019940076427738011 • combinedProjected = endpoint := by
    have split : 16019940076427738011 = 65536 * 244444886420100 + 64411 := by decide
    rw [split, Nat.mul_comm 65536 244444886420100, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  simpa only [show 37220200115549684379403037 / 2323367 = 16019940076427738011 by decide]
    using prefix4

theorem exponent_nonzero :
    (37220200115549684379403037 / 2323367 : Nat) • combinedProjected ≠ 0 := by
  rw [exponent_relation]
  decide +kernel

theorem endpoint_coordinate_nonzero :
    (groupU (178 : F) 2 endpoint).getD 0 ≠ 0 := by
  decide +kernel

end Cryptopals.ConcreteChallenge60TwistCombinedOrder2323367
