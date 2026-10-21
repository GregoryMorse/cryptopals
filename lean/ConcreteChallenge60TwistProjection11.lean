import ConcreteChallenge60TwistWitnesses

/-! Kernel-checked 16-bit Horner certificate for the first published twist cofactor. -/
namespace Cryptopals.ConcreteChallenge60TwistProjection11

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
  exact .some 163417325312597615562716833883447926021
    5043193779005724888578212226976836031
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    4096 • twistSeed6 = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 161951350469292535853738279125548997674
    69909673227386914216741360773445954613
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 30172 • twistSeed6 = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 8740825540356013057809509725305650789
    20266271245830129282696407396396670015
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 49929 • twistSeed6 = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 27028288118971716969541648200820680004
    69940709146254592282725425112310536267
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 8565 • twistSeed6 = checkpoint4 := by
  decide +kernel

private def checkpoint5 : Twist.Point := by
  exact .some 27444405429252143140210736961205971323
    91036768216863152141415558077624014522
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 5237 • twistSeed6 = checkpoint5 := by
  decide +kernel

private def checkpoint6 : Twist.Point := by
  exact .some 5648345515435866770487578499601761113
    222405461806917451303518331287664042973
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage6 :
    65536 • checkpoint5 + 3344 • twistSeed6 = checkpoint6 := by
  decide +kernel

private def checkpoint7 : Twist.Point := by
  exact .some 146647501738224762315634579598393266114
    20527054686767759583275579031666640666
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage7 :
    65536 • checkpoint6 + 64651 • twistSeed6 = checkpoint7 := by
  decide +kernel

theorem stage8 :
    65536 • checkpoint7 + 24300 • twistSeed6 = -twistPoint11 := by
  decide +kernel

theorem seed6_projection11 :
    (233970423115425145549737651362517029924 / 11 : Nat) • twistSeed6 =
      -twistPoint11 := by
  have prefix1 : 4096 • twistSeed6 = checkpoint1 := by
    exact stage1
  have prefix2 : 268465628 • twistSeed6 = checkpoint2 := by
    have split : 268465628 = 65536 * 4096 + 30172 := by decide
    rw [split, Nat.mul_comm 65536 4096, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 17594163446537 • twistSeed6 = checkpoint3 := by
    have split : 17594163446537 = 65536 * 268465628 + 49929 := by decide
    rw [split, Nat.mul_comm 65536 268465628, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 1153051095632257397 • twistSeed6 = checkpoint4 := by
    have split : 1153051095632257397 = 65536 * 17594163446537 + 8565 := by decide
    rw [split, Nat.mul_comm 65536 17594163446537, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 75566356603355620775029 • twistSeed6 = checkpoint5 := by
    have split : 75566356603355620775029 = 65536 * 1153051095632257397 + 5237 := by decide
    rw [split, Nat.mul_comm 65536 1153051095632257397, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  have prefix6 : 4952316746357513963112303888 • twistSeed6 = checkpoint6 := by
    have split : 4952316746357513963112303888 = 65536 * 75566356603355620775029 + 3344 := by decide
    rw [split, Nat.mul_comm 65536 75566356603355620775029, add_nsmul, mul_nsmul, prefix5]
    exact stage6
  have prefix7 : 324555030289286035086527947668619 • twistSeed6 = checkpoint7 := by
    have split : 324555030289286035086527947668619 = 65536 * 4952316746357513963112303888 + 64651 := by decide
    rw [split, Nat.mul_comm 65536 4952316746357513963112303888, add_nsmul, mul_nsmul, prefix6]
    exact stage7
  have prefix8 : 21270038465038649595430695578410639084 • twistSeed6 = -twistPoint11 := by
    have split : 21270038465038649595430695578410639084 = 65536 * 324555030289286035086527947668619 + 24300 := by decide
    rw [split, Nat.mul_comm 65536 324555030289286035086527947668619, add_nsmul, mul_nsmul, prefix7]
    exact stage8
  simpa only [show 233970423115425145549737651362517029924 / 11 =
      21270038465038649595430695578410639084 by decide] using prefix8

theorem seed6_projection11_exact_order :
    addOrderOf ((233970423115425145549737651362517029924 / 11 : Nat) •
      twistSeed6) = 11 := by
  rw [seed6_projection11]
  simpa using twistPoint11_exact_order

theorem seed6_projection11_coordinate :
    groupU (178 : F) 2
      ((233970423115425145549737651362517029924 / 11 : Nat) • twistSeed6) =
        some 173527332646559565669040569905840307859 := by
  rw [seed6_projection11]
  simpa only [groupU_neg] using twistPoint11_coordinate

end Cryptopals.ConcreteChallenge60TwistProjection11
