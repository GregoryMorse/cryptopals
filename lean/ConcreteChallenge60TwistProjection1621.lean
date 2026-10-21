import ConcreteChallenge60TwistWitnesses

/-! Kernel-checked 16-bit Horner certificate for the published twist cofactor. -/
namespace Cryptopals.ConcreteChallenge60TwistProjection1621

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
  exact .some 212794753630434457695992342523949474815
    202048729282833912657426414870122026576
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    27 • twistSeed6 = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 222202444565838602748576690092628400379
    30989981735364957054747679934427003210
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 52318 • twistSeed6 = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 87422880015104764017076259781070306625
    96992580538853133708632351967291433384
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 13195 • twistSeed6 = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 24946329735728143590756912220879342879
    28777657324565746890118846487709538172
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 23183 • twistSeed6 = checkpoint4 := by
  decide +kernel

private def checkpoint5 : Twist.Point := by
  exact .some 193333766911353903006248129022788671528
    181174191945745662392189107827655237731
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 47095 • twistSeed6 = checkpoint5 := by
  decide +kernel

private def checkpoint6 : Twist.Point := by
  exact .some 161101828221592945529242450075207711365
    202903738297524751867401285808756721728
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage6 :
    65536 • checkpoint5 + 20884 • twistSeed6 = checkpoint6 := by
  decide +kernel

private def checkpoint7 : Twist.Point := by
  exact .some 181527109779690454520832080784327209765
    141975883823632363263361524730421044874
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage7 :
    65536 • checkpoint6 + 16448 • twistSeed6 = checkpoint7 := by
  decide +kernel

theorem stage8 :
    65536 • checkpoint7 + 49044 • twistSeed6 = -twistPoint1621 := by
  decide +kernel

theorem seed6_projection1621 :
    (233970423115425145549737651362517029924 / 1621 : Nat) • twistSeed6 =
      -twistPoint1621 := by
  have prefix1 : 27 • twistSeed6 = checkpoint1 := by
    exact stage1
  have prefix2 : 1821790 • twistSeed6 = checkpoint2 := by
    have split : 1821790 = 65536 * 27 + 52318 := by decide
    rw [split, Nat.mul_comm 65536 27, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 119392842635 • twistSeed6 = checkpoint3 := by
    have split : 119392842635 = 65536 * 1821790 + 13195 := by decide
    rw [split, Nat.mul_comm 65536 1821790, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 7824529334950543 • twistSeed6 = checkpoint4 := by
    have split : 7824529334950543 = 65536 * 119392842635 + 23183 := by decide
    rw [split, Nat.mul_comm 65536 119392842635, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 512788354495318833143 • twistSeed6 = checkpoint5 := by
    have split : 512788354495318833143 = 65536 * 7824529334950543 + 47095 := by decide
    rw [split, Nat.mul_comm 65536 7824529334950543, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  have prefix6 : 33606097600205215048880532 • twistSeed6 = checkpoint6 := by
    have split : 33606097600205215048880532 = 65536 * 512788354495318833143 + 20884 := by decide
    rw [split, Nat.mul_comm 65536 512788354495318833143, add_nsmul, mul_nsmul, prefix5]
    exact stage6
  have prefix7 : 2202409212327048973443434561600 • twistSeed6 = checkpoint7 := by
    have split : 2202409212327048973443434561600 = 65536 * 33606097600205215048880532 + 16448 := by decide
    rw [split, Nat.mul_comm 65536 33606097600205215048880532, add_nsmul, mul_nsmul, prefix6]
    exact stage7
  have prefix8 : 144337090139065481523588927429066644 • twistSeed6 = -twistPoint1621 := by
    have split : 144337090139065481523588927429066644 = 65536 * 2202409212327048973443434561600 + 49044 := by decide
    rw [split, Nat.mul_comm 65536 2202409212327048973443434561600, add_nsmul, mul_nsmul, prefix7]
    exact stage8
  simpa only [show 233970423115425145549737651362517029924 / 1621 =
      144337090139065481523588927429066644 by decide] using prefix8

theorem seed6_projection1621_exact_order :
    addOrderOf ((233970423115425145549737651362517029924 / 1621 : Nat) •
      twistSeed6) = 1621 := by
  rw [seed6_projection1621]
  simpa using twistPoint1621_exact_order

theorem seed6_projection1621_coordinate :
    groupU (178 : F) 2
      ((233970423115425145549737651362517029924 / 1621 : Nat) • twistSeed6) =
        some 130899696053598384967121774002506011072 := by
  rw [seed6_projection1621]
  simpa only [groupU_neg] using twistPoint1621_coordinate

end Cryptopals.ConcreteChallenge60TwistProjection1621
