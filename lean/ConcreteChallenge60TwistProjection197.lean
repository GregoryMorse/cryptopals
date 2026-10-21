import ConcreteChallenge60TwistWitnesses

/-! Kernel-checked 16-bit Horner certificate for the published twist cofactor. -/
namespace Cryptopals.ConcreteChallenge60TwistProjection197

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
  exact .some 71543031842007521165512357121434905552
    123082452386812561826018339835049720028
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    228 • twistSeed6 = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 149974555826937060107314461069248248136
    221409317759005197250303187858526806847
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 48258 • twistSeed6 = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 213872174402159718630224510851585185855
    87157716870776156969783614734935822532
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 38050 • twistSeed6 = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 111038552256384438318619110134632315374
    226879982916306340073144939950084999138
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 62022 • twistSeed6 = checkpoint4 := by
  decide +kernel

private def checkpoint5 : Twist.Point := by
  exact .some 213439994902805942770947822834173563200
    198893115405881681427906427393561764861
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 13931 • twistSeed6 = checkpoint5 := by
  decide +kernel

private def checkpoint6 : Twist.Point := by
  exact .some 81289921268470910471454351780923170162
    113977502858006245975470078822844521762
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage6 :
    65536 • checkpoint5 + 58736 • twistSeed6 = checkpoint6 := by
  decide +kernel

private def checkpoint7 : Twist.Point := by
  exact .some 223671757372708421970696317878019184156
    197197908774286267484006038109342993631
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage7 :
    65536 • checkpoint6 + 46191 • twistSeed6 = checkpoint7 := by
  decide +kernel

theorem stage8 :
    65536 • checkpoint7 + 48596 • twistSeed6 = -twistPoint197 := by
  decide +kernel

theorem seed6_projection197 :
    (233970423115425145549737651362517029924 / 197 : Nat) • twistSeed6 =
      -twistPoint197 := by
  have prefix1 : 228 • twistSeed6 = checkpoint1 := by
    exact stage1
  have prefix2 : 14990466 • twistSeed6 = checkpoint2 := by
    have split : 14990466 = 65536 * 228 + 48258 := by decide
    rw [split, Nat.mul_comm 65536 228, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 982415217826 • twistSeed6 = checkpoint3 := by
    have split : 982415217826 = 65536 * 14990466 + 38050 := by decide
    rw [split, Nat.mul_comm 65536 14990466, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 64383563715506758 • twistSeed6 = checkpoint4 := by
    have split : 64383563715506758 = 65536 * 982415217826 + 62022 := by decide
    rw [split, Nat.mul_comm 65536 982415217826, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 4219441231659450906219 • twistSeed6 = checkpoint5 := by
    have split : 4219441231659450906219 = 65536 * 64383563715506758 + 13931 := by decide
    rw [split, Nat.mul_comm 65536 64383563715506758, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  have prefix6 : 276525300558033774590027120 • twistSeed6 = checkpoint6 := by
    have split : 276525300558033774590027120 = 65536 * 4219441231659450906219 + 58736 := by decide
    rw [split, Nat.mul_comm 65536 4219441231659450906219, add_nsmul, mul_nsmul, prefix5]
    exact stage6
  have prefix7 : 18122362097371301451532017382511 • twistSeed6 = checkpoint7 := by
    have split : 18122362097371301451532017382511 = 65536 * 276525300558033774590027120 + 46191 := by decide
    rw [split, Nat.mul_comm 65536 276525300558033774590027120, add_nsmul, mul_nsmul, prefix6]
    exact stage7
  have prefix8 : 1187667122413325611927602291180289492 • twistSeed6 = -twistPoint197 := by
    have split : 1187667122413325611927602291180289492 = 65536 * 18122362097371301451532017382511 + 48596 := by decide
    rw [split, Nat.mul_comm 65536 18122362097371301451532017382511, add_nsmul, mul_nsmul, prefix7]
    exact stage8
  simpa only [show 233970423115425145549737651362517029924 / 197 =
      1187667122413325611927602291180289492 by decide] using prefix8

theorem seed6_projection197_exact_order :
    addOrderOf ((233970423115425145549737651362517029924 / 197 : Nat) •
      twistSeed6) = 197 := by
  rw [seed6_projection197]
  simpa using twistPoint197_exact_order

theorem seed6_projection197_coordinate :
    groupU (178 : F) 2
      ((233970423115425145549737651362517029924 / 197 : Nat) • twistSeed6) =
        some 52396524416597651409496864644031797999 := by
  rw [seed6_projection197]
  simpa only [groupU_neg] using twistPoint197_coordinate

end Cryptopals.ConcreteChallenge60TwistProjection197
