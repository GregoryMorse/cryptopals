import ConcreteChallenge60TwistProjectionCombined

/-! A bounded-memory Mathlib scalar certificate excluding a proper divisor
    of the published combined twist order. -/
namespace Cryptopals.ConcreteChallenge60TwistCombinedOrder405373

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
  exact .some 231337574606966073358849291159728784484
    183458788163426774984819993762597013851
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    4 • combinedProjected = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 15814655453584359544762494890744992482
    104843524670380296639252633779390228733
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 64056 • combinedProjected = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 125667910753278697306338802344451099292
    107085148134997682508311938307545818893
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 6705 • combinedProjected = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 17067898734622995668395336624972514291
    83764253921022925406923791394702176829
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 46835 • combinedProjected = checkpoint4 := by
  decide +kernel

def endpoint : Twist.Point := by
  exact .some 44449752676270778238434687633786376460
    16652533324544016562771299089480224448
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 29729 • combinedProjected = endpoint := by
  decide +kernel

theorem exponent_relation :
    (37220200115549684379403037 / 405373 : Nat) • combinedProjected =
      endpoint := by
  have prefix1 : 4 • combinedProjected = checkpoint1 := by
    exact stage1
  have prefix2 : 326200 • combinedProjected = checkpoint2 := by
    have split : 326200 = 65536 * 4 + 64056 := by decide
    rw [split, Nat.mul_comm 65536 4, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 21377849905 • combinedProjected = checkpoint3 := by
    have split : 21377849905 = 65536 * 326200 + 6705 := by decide
    rw [split, Nat.mul_comm 65536 326200, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 1401018771420915 • combinedProjected = checkpoint4 := by
    have split : 1401018771420915 = 65536 * 21377849905 + 46835 := by decide
    rw [split, Nat.mul_comm 65536 21377849905, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 91817166203841115169 • combinedProjected = endpoint := by
    have split : 91817166203841115169 = 65536 * 1401018771420915 + 29729 := by decide
    rw [split, Nat.mul_comm 65536 1401018771420915, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  simpa only [show 37220200115549684379403037 / 405373 = 91817166203841115169 by decide]
    using prefix5

theorem exponent_nonzero :
    (37220200115549684379403037 / 405373 : Nat) • combinedProjected ≠ 0 := by
  rw [exponent_relation]
  decide +kernel

theorem endpoint_coordinate_nonzero :
    (groupU (178 : F) 2 endpoint).getD 0 ≠ 0 := by
  decide +kernel

end Cryptopals.ConcreteChallenge60TwistCombinedOrder405373
