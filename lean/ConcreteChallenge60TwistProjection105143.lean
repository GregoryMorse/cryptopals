import ConcreteChallenge60TwistWitnesses

/-! Kernel-checked 16-bit Horner certificate for the published twist cofactor. -/
namespace Cryptopals.ConcreteChallenge60TwistProjection105143

open Cryptopals.ConcreteCurve
open Cryptopals.QuadraticTwistCount
open Cryptopals.QuadraticTwistLadder
open Cryptopals.QuadraticTwistProjective
open Cryptopals.ConcreteChallenge60TwistWitnesses

private abbrev Twist := shortCurve (shortA (178 : F) * 2 ^ 2)
  (shortB (178 : F) * 2 ^ 3)

set_option maxRecDepth 100000
set_option maxHeartbeats 0

private def checkpoint1 : Twist.Point := by
  exact .some 227597951622598173046282721469498152390
    111820819026833141111289098889249349676
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    28086 • twistSeed6 = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 221050909914487894256005477131400546474
    90549442552109307855586165593990600057
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 47133 • twistSeed6 = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 134287841654410982425276020438226501410
    119562783145095625284085789479924883578
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 13189 • twistSeed6 = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 190370036136854617212391320716571453886
    64884488328162306350657670972628213287
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 65415 • twistSeed6 = checkpoint4 := by
  decide +kernel

private def checkpoint5 : Twist.Point := by
  exact .some 190435902463983840223341921042868085465
    14454380371000508364316259778906608548
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 243 • twistSeed6 = checkpoint5 := by
  decide +kernel

private def checkpoint6 : Twist.Point := by
  exact .some 207201517202159556420396462333404045021
    100251063750657317391340416350670349460
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage6 :
    65536 • checkpoint5 + 28725 • twistSeed6 = checkpoint6 := by
  decide +kernel

theorem stage7 :
    65536 • checkpoint6 + 30972 • twistSeed6 = -twistPoint105143 := by
  decide +kernel

theorem seed6_projection105143 :
    (233970423115425145549737651362517029924 / 105143 : Nat) • twistSeed6 =
      -twistPoint105143 := by
  have prefix1 : 28086 • twistSeed6 = checkpoint1 := by
    exact stage1
  have prefix2 : 1840691229 • twistSeed6 = checkpoint2 := by
    have split : 1840691229 = 65536 * 28086 + 47133 := by decide
    rw [split, Nat.mul_comm 65536 28086, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 120631540396933 • twistSeed6 = checkpoint3 := by
    have split : 120631540396933 = 65536 * 1840691229 + 13189 := by decide
    rw [split, Nat.mul_comm 65536 1840691229, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 7905708631453466503 • twistSeed6 = checkpoint4 := by
    have split : 7905708631453466503 = 65536 * 120631540396933 + 65415 := by decide
    rw [split, Nat.mul_comm 65536 120631540396933, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 518108520870934380740851 • twistSeed6 = checkpoint5 := by
    have split : 518108520870934380740851 = 65536 * 7905708631453466503 + 243 := by decide
    rw [split, Nat.mul_comm 65536 7905708631453466503, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  have prefix6 : 33954760023797555576232439861 • twistSeed6 = checkpoint6 := by
    have split : 33954760023797555576232439861 = 65536 * 518108520870934380740851 + 28725 := by decide
    rw [split, Nat.mul_comm 65536 518108520870934380740851, add_nsmul, mul_nsmul, prefix5]
    exact stage6
  have prefix7 : 2225259152919596602243969178761468 • twistSeed6 = -twistPoint105143 := by
    have split : 2225259152919596602243969178761468 = 65536 * 33954760023797555576232439861 + 30972 := by decide
    rw [split, Nat.mul_comm 65536 33954760023797555576232439861, add_nsmul, mul_nsmul, prefix6]
    exact stage7
  simpa only [show 233970423115425145549737651362517029924 / 105143 =
      2225259152919596602243969178761468 by decide] using prefix7

theorem seed6_projection105143_exact_order :
    addOrderOf ((233970423115425145549737651362517029924 / 105143 : Nat) •
      twistSeed6) = 105143 := by
  rw [seed6_projection105143]
  simpa using twistPoint105143_exact_order

theorem seed6_projection105143_coordinate :
    groupU (178 : F) 2
      ((233970423115425145549737651362517029924 / 105143 : Nat) • twistSeed6) =
        some 40849869740882110723072970343589825 := by
  rw [seed6_projection105143]
  simpa only [groupU_neg] using twistPoint105143_coordinate

end Cryptopals.ConcreteChallenge60TwistProjection105143
