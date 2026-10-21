import ConcreteChallenge60TwistWitnesses

/-! Kernel-checked 16-bit Horner certificate for the published twist cofactor. -/
namespace Cryptopals.ConcreteChallenge60TwistProjection2323367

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
  exact .some 163430665378000173177685047699443287231
    38333189527530850612882327559512217065
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    1271 • twistSeed6 = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 83450792226220369929660493721967791165
    137280226954401149125091504289067731391
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 3454 • twistSeed6 = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 11302362159822519007637633307010073489
    162768010919723609014166244930675163291
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 16595 • twistSeed6 = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 81352470299160530030803512368548925604
    129608864583095510332893473445969737827
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 30251 • twistSeed6 = checkpoint4 := by
  decide +kernel

private def checkpoint5 : Twist.Point := by
  exact .some 131410540377049268381050672644967220232
    155648102416793456699708778503778687481
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 58187 • twistSeed6 = checkpoint5 := by
  decide +kernel

private def checkpoint6 : Twist.Point := by
  exact .some 174007900979480771838399828333051839762
    172065111491553293692362741709750137198
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage6 :
    65536 • checkpoint5 + 19589 • twistSeed6 = checkpoint6 := by
  decide +kernel

theorem stage7 :
    65536 • checkpoint6 + 24380 • twistSeed6 = -twistPoint2323367 := by
  decide +kernel

theorem seed6_projection2323367 :
    (233970423115425145549737651362517029924 / 2323367 : Nat) • twistSeed6 =
      -twistPoint2323367 := by
  have prefix1 : 1271 • twistSeed6 = checkpoint1 := by
    exact stage1
  have prefix2 : 83299710 • twistSeed6 = checkpoint2 := by
    have split : 83299710 = 65536 * 1271 + 3454 := by decide
    rw [split, Nat.mul_comm 65536 1271, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 5459129811155 • twistSeed6 = checkpoint3 := by
    have split : 5459129811155 = 65536 * 83299710 + 16595 := by decide
    rw [split, Nat.mul_comm 65536 83299710, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 357769531303884331 • twistSeed6 = checkpoint4 := by
    have split : 357769531303884331 = 65536 * 5459129811155 + 30251 := by decide
    rw [split, Nat.mul_comm 65536 5459129811155, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 23446784003531363574603 • twistSeed6 = checkpoint5 := by
    have split : 23446784003531363574603 = 65536 * 357769531303884331 + 58187 := by decide
    rw [split, Nat.mul_comm 65536 357769531303884331, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  have prefix6 : 1536608436455431443225201797 • twistSeed6 = checkpoint6 := by
    have split : 1536608436455431443225201797 = 65536 * 23446784003531363574603 + 19589 := by decide
    rw [split, Nat.mul_comm 65536 23446784003531363574603, add_nsmul, mul_nsmul, prefix5]
    exact stage6
  have prefix7 : 100703170491543155063206824992572 • twistSeed6 = -twistPoint2323367 := by
    have split : 100703170491543155063206824992572 = 65536 * 1536608436455431443225201797 + 24380 := by decide
    rw [split, Nat.mul_comm 65536 1536608436455431443225201797, add_nsmul, mul_nsmul, prefix6]
    exact stage7
  simpa only [show 233970423115425145549737651362517029924 / 2323367 =
      100703170491543155063206824992572 by decide] using prefix7

theorem seed6_projection2323367_exact_order :
    addOrderOf ((233970423115425145549737651362517029924 / 2323367 : Nat) •
      twistSeed6) = 2323367 := by
  rw [seed6_projection2323367]
  simpa using twistPoint2323367_exact_order

theorem seed6_projection2323367_coordinate :
    groupU (178 : F) 2
      ((233970423115425145549737651362517029924 / 2323367 : Nat) • twistSeed6) =
        some 221386548360177329638911329950626002622 := by
  rw [seed6_projection2323367]
  simpa only [groupU_neg] using twistPoint2323367_coordinate

end Cryptopals.ConcreteChallenge60TwistProjection2323367
