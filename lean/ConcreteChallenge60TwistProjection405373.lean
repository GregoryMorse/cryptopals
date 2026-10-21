import ConcreteChallenge60TwistWitnesses

/-! Kernel-checked 16-bit Horner certificate for the published twist cofactor. -/
namespace Cryptopals.ConcreteChallenge60TwistProjection405373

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
  exact .some 57235567021737034177264807334555511786
    176379147767130947920160683207723571221
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    7284 • twistSeed6 = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 204272010534173742612236339422742660751
    131258637875942426479651188504121030762
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 62239 • twistSeed6 = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 150588150675243945982754008240953940367
    61668309340541159914256635811708592192
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 52737 • twistSeed6 = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 65723037212813942272326837259022134476
    83585864584716619255223431659134541749
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 49438 • twistSeed6 = checkpoint4 := by
  decide +kernel

private def checkpoint5 : Twist.Point := by
  exact .some 83876920374080586961772242791099243720
    186810836272764414194113199652944978650
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 43182 • twistSeed6 = checkpoint5 := by
  decide +kernel

private def checkpoint6 : Twist.Point := by
  exact .some 72210761969913655538654887921575778181
    19191537773214852460620250081786870961
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage6 :
    65536 • checkpoint5 + 34465 • twistSeed6 = checkpoint6 := by
  decide +kernel

theorem stage7 :
    65536 • checkpoint6 + 58868 • twistSeed6 = -twistPoint405373 := by
  decide +kernel

theorem seed6_projection405373 :
    (233970423115425145549737651362517029924 / 405373 : Nat) • twistSeed6 =
      -twistPoint405373 := by
  have prefix1 : 7284 • twistSeed6 = checkpoint1 := by
    exact stage1
  have prefix2 : 477426463 • twistSeed6 = checkpoint2 := by
    have split : 477426463 = 65536 * 7284 + 62239 := by decide
    rw [split, Nat.mul_comm 65536 7284, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 31288620731905 • twistSeed6 = checkpoint3 := by
    have split : 31288620731905 = 65536 * 477426463 + 52737 := by decide
    rw [split, Nat.mul_comm 65536 477426463, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 2050531048286175518 • twistSeed6 = checkpoint4 := by
    have split : 2050531048286175518 = 65536 * 31288620731905 + 49438 := by decide
    rw [split, Nat.mul_comm 65536 31288620731905, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 134383602780482798790830 • twistSeed6 = checkpoint5 := by
    have split : 134383602780482798790830 = 65536 * 2050531048286175518 + 43182 := by decide
    rw [split, Nat.mul_comm 65536 2050531048286175518, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  have prefix6 : 8806963791821720701555869345 • twistSeed6 = checkpoint6 := by
    have split : 8806963791821720701555869345 = 65536 * 134383602780482798790830 + 34465 := by decide
    rw [split, Nat.mul_comm 65536 134383602780482798790830, add_nsmul, mul_nsmul, prefix5]
    exact stage6
  have prefix7 : 577173179060828287897165453452788 • twistSeed6 = -twistPoint405373 := by
    have split : 577173179060828287897165453452788 = 65536 * 8806963791821720701555869345 + 58868 := by decide
    rw [split, Nat.mul_comm 65536 8806963791821720701555869345, add_nsmul, mul_nsmul, prefix6]
    exact stage7
  simpa only [show 233970423115425145549737651362517029924 / 405373 =
      577173179060828287897165453452788 by decide] using prefix7

theorem seed6_projection405373_exact_order :
    addOrderOf ((233970423115425145549737651362517029924 / 405373 : Nat) •
      twistSeed6) = 405373 := by
  rw [seed6_projection405373]
  simpa using twistPoint405373_exact_order

theorem seed6_projection405373_coordinate :
    groupU (178 : F) 2
      ((233970423115425145549737651362517029924 / 405373 : Nat) • twistSeed6) =
        some 180463862953742215773752531127002241311 := by
  rw [seed6_projection405373]
  simpa only [groupU_neg] using twistPoint405373_coordinate

end Cryptopals.ConcreteChallenge60TwistProjection405373
