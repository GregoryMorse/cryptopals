import ConcreteChallenge60TwistWitnesses
import ConcreteChallenge60OrderElementary

/-! Kernel-checked 16-bit Horner certificate for the published twist cofactor. -/
namespace Cryptopals.ConcreteChallenge60TwistProjectionCombined

open Cryptopals.ConcreteCurve
open Cryptopals.QuadraticTwistCount
open Cryptopals.QuadraticTwistLadder
open Cryptopals.QuadraticTwistProjective
open Cryptopals.ConcreteChallenge60TwistWitnesses
open Cryptopals.ConcreteChallenge60TwistCount
open Cryptopals.ConcreteChallenge60OrderElementary

private abbrev Twist := shortCurve (shortA (178 : F) * 2 ^ 2)
  (shortB (178 : F) * 2 ^ 3)

set_option maxRecDepth 100000
set_option maxHeartbeats 0

private def checkpoint1 : Twist.Point := by
  exact .some 216070307168258774377720896395474723136
    134989877061423899106848537713027751253
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    1463 • twistSeed1000 = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 12744494585302559655482557812339465446
    158550512204782593936024750954956068936
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 39320 • twistSeed1000 = checkpoint2 := by
  decide +kernel

def combinedProjected : Twist.Point := by
  exact .some 196206556217091331997063725515502040787
    43992496624060474848120951290339316421
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem combinedProjected_coordinate :
    groupU (178 : F) 2 combinedProjected =
      some 215088489666258238760691880172832029182 := by
  decide +kernel

theorem stage3 :
    65536 • checkpoint2 + 26484 • twistSeed1000 = combinedProjected := by
  decide +kernel

theorem seed1000_projectionCombined :
    (233970423115425145549737651362517029924 / 37220200115549684379403037 : Nat) • twistSeed1000 =
      combinedProjected := by
  have prefix1 : 1463 • twistSeed1000 = checkpoint1 := by
    exact stage1
  have prefix2 : 95918488 • twistSeed1000 = checkpoint2 := by
    have split : 95918488 = 65536 * 1463 + 39320 := by decide
    rw [split, Nat.mul_comm 65536 1463, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 6286114056052 • twistSeed1000 = combinedProjected := by
    have split : 6286114056052 = 65536 * 95918488 + 26484 := by decide
    rw [split, Nat.mul_comm 65536 95918488, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  simpa only [show 233970423115425145549737651362517029924 / 37220200115549684379403037 =
      6286114056052 by decide] using prefix3

theorem seed1000_projection_coordinate :
    groupU (178 : F) 2
      ((233970423115425145549737651362517029924 / 37220200115549684379403037 : Nat) • twistSeed1000) =
        some 215088489666258238760691880172832029182 := by
  rw [seed1000_projectionCombined]
  exact combinedProjected_coordinate

theorem combinedProjected_period :
    (37220200115549684379403037 : Nat) • combinedProjected = 0 := by
  have card : Nat.card Twist.Point =
      233970423115425145549737651362517029924 := by
    change Nat.card (shortCurve (shortA (178 : F) * 2 ^ 2)
      (shortB (178 : F) * 2 ^ 3)).Point = _
    rw [published_twist_curve_eq]
    exact twist_order_unconditional
  have divisor : addOrderOf twistSeed1000 ∣
      233970423115425145549737651362517029924 := by
    simpa [card] using addOrderOf_dvd_natCard twistSeed1000
  have period : (233970423115425145549737651362517029924 : Nat) •
      twistSeed1000 = 0 :=
    addOrderOf_dvd_iff_nsmul_eq_zero.mp divisor
  rw [← seed1000_projectionCombined]
  rw [← mul_nsmul]
  have factor : 37220200115549684379403037 *
      (233970423115425145549737651362517029924 /
        37220200115549684379403037) =
        233970423115425145549737651362517029924 := by decide
  rw [factor]
  exact period

end Cryptopals.ConcreteChallenge60TwistProjectionCombined
