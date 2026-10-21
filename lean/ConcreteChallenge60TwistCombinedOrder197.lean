import ConcreteChallenge60TwistProjectionCombined

/-! A bounded-memory Mathlib scalar certificate excluding a proper divisor
    of the published combined twist order. -/
namespace Cryptopals.ConcreteChallenge60TwistCombinedOrder197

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
  exact .some 55876064044443961516161357155941655605
    152510466551790147447189981686832345185
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    10242 • combinedProjected = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 19026856079665664543864741820814622989
    178371462030718093491942047161708862616
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 12339 • combinedProjected = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 184357657257642365292373772168979777239
    64320678932688172541409020678261878698
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 10381 • combinedProjected = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 88218210395201176332223384840376868216
    184979651121296075733908310027780018201
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 5572 • combinedProjected = checkpoint4 := by
  decide +kernel

def endpoint : Twist.Point := by
  exact .some 112069798129477090350590495419119701458
    44213056391800904672036014039025680643
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 11897 • combinedProjected = endpoint := by
  decide +kernel

theorem exponent_relation :
    (37220200115549684379403037 / 197 : Nat) • combinedProjected =
      endpoint := by
  have prefix1 : 10242 • combinedProjected = checkpoint1 := by
    exact stage1
  have prefix2 : 671232051 • combinedProjected = checkpoint2 := by
    have split : 671232051 = 65536 * 10242 + 12339 := by decide
    rw [split, Nat.mul_comm 65536 10242, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 43989863704717 • combinedProjected = checkpoint3 := by
    have split : 43989863704717 = 65536 * 671232051 + 10381 := by decide
    rw [split, Nat.mul_comm 65536 671232051, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 2882919707752338884 • combinedProjected = checkpoint4 := by
    have split : 2882919707752338884 = 65536 * 43989863704717 + 5572 := by decide
    rw [split, Nat.mul_comm 65536 43989863704717, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 188935025967257281113721 • combinedProjected = endpoint := by
    have split : 188935025967257281113721 = 65536 * 2882919707752338884 + 11897 := by decide
    rw [split, Nat.mul_comm 65536 2882919707752338884, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  simpa only [show 37220200115549684379403037 / 197 = 188935025967257281113721 by decide]
    using prefix5

theorem exponent_nonzero :
    (37220200115549684379403037 / 197 : Nat) • combinedProjected ≠ 0 := by
  rw [exponent_relation]
  decide +kernel

theorem endpoint_coordinate_nonzero :
    (groupU (178 : F) 2 endpoint).getD 0 ≠ 0 := by
  decide +kernel

end Cryptopals.ConcreteChallenge60TwistCombinedOrder197
