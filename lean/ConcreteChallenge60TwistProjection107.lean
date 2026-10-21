import ConcreteChallenge60TwistWitnesses

/-! Kernel-checked 16-bit Horner certificate for the published twist cofactor. -/
namespace Cryptopals.ConcreteChallenge60TwistProjection107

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
  exact .some 217521860135762066294839682801530807691
    72522726800143243604196787788344013355
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage1 :
    421 • twistSeed6 = checkpoint1 := by
  decide +kernel

private def checkpoint2 : Twist.Point := by
  exact .some 166922636295063429601319684935806213355
    23359782275148945973014178432212341133
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage2 :
    65536 • checkpoint1 + 8614 • twistSeed6 = checkpoint2 := by
  decide +kernel

private def checkpoint3 : Twist.Point := by
  exact .some 190399330995353693247319243196599253850
    75074843970608897216619416775096363784
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage3 :
    65536 • checkpoint2 + 16157 • twistSeed6 = checkpoint3 := by
  decide +kernel

private def checkpoint4 : Twist.Point := by
  exact .some 202726376284697110838818678990119056505
    75902611476866920077841020011089552287
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage4 :
    65536 • checkpoint3 + 42529 • twistSeed6 = checkpoint4 := by
  decide +kernel

private def checkpoint5 : Twist.Point := by
  exact .some 97888296418902514020956607741210742340
    33823349433756407791005211195649198788
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage5 :
    65536 • checkpoint4 + 37287 • twistSeed6 = checkpoint5 := by
  decide +kernel

private def checkpoint6 : Twist.Point := by
  exact .some 154166201364828540003746750875307399458
    134162807740424814630347261803132213295
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage6 :
    65536 • checkpoint5 + 35868 • twistSeed6 = checkpoint6 := by
  decide +kernel

private def checkpoint7 : Twist.Point := by
  exact .some 218231683191427646113400341167245526111
    108811557577481102971878867161554638697
    (Twist.equation_iff_nonsingular.mp
      ((shortCurve_equation_iff _ _ _ _).mpr (by decide +kernel)))

theorem stage7 :
    65536 • checkpoint6 + 4196 • twistSeed6 = checkpoint7 := by
  decide +kernel

theorem stage8 :
    65536 • checkpoint7 + 30060 • twistSeed6 = twistPoint107 := by
  decide +kernel

theorem seed6_projection107 :
    (233970423115425145549737651362517029924 / 107 : Nat) • twistSeed6 =
      twistPoint107 := by
  have prefix1 : 421 • twistSeed6 = checkpoint1 := by
    exact stage1
  have prefix2 : 27599270 • twistSeed6 = checkpoint2 := by
    have split : 27599270 = 65536 * 421 + 8614 := by decide
    rw [split, Nat.mul_comm 65536 421, add_nsmul, mul_nsmul, prefix1]
    exact stage2
  have prefix3 : 1808745774877 • twistSeed6 = checkpoint3 := by
    have split : 1808745774877 = 65536 * 27599270 + 16157 := by decide
    rw [split, Nat.mul_comm 65536 27599270, add_nsmul, mul_nsmul, prefix2]
    exact stage3
  have prefix4 : 118537963102381601 • twistSeed6 = checkpoint4 := by
    have split : 118537963102381601 = 65536 * 1808745774877 + 42529 := by decide
    rw [split, Nat.mul_comm 65536 1808745774877, add_nsmul, mul_nsmul, prefix3]
    exact stage4
  have prefix5 : 7768503949877680640423 • twistSeed6 = checkpoint5 := by
    have split : 7768503949877680640423 = 65536 * 118537963102381601 + 37287 := by decide
    rw [split, Nat.mul_comm 65536 118537963102381601, add_nsmul, mul_nsmul, prefix4]
    exact stage5
  have prefix6 : 509116674859183678450797596 • twistSeed6 = checkpoint6 := by
    have split : 509116674859183678450797596 = 65536 * 7768503949877680640423 + 35868 := by decide
    rw [split, Nat.mul_comm 65536 7768503949877680640423, add_nsmul, mul_nsmul, prefix5]
    exact stage6
  have prefix7 : 33365470403571461550951471255652 • twistSeed6 = checkpoint7 := by
    have split : 33365470403571461550951471255652 = 65536 * 509116674859183678450797596 + 4196 := by decide
    rw [split, Nat.mul_comm 65536 509116674859183678450797596, add_nsmul, mul_nsmul, prefix6]
    exact stage7
  have prefix8 : 2186639468368459304203155620210439532 • twistSeed6 = twistPoint107 := by
    have split : 2186639468368459304203155620210439532 = 65536 * 33365470403571461550951471255652 + 30060 := by decide
    rw [split, Nat.mul_comm 65536 33365470403571461550951471255652, add_nsmul, mul_nsmul, prefix7]
    exact stage8
  simpa only [show 233970423115425145549737651362517029924 / 107 =
      2186639468368459304203155620210439532 by decide] using prefix8

theorem seed6_projection107_exact_order :
    addOrderOf ((233970423115425145549737651362517029924 / 107 : Nat) •
      twistSeed6) = 107 := by
  rw [seed6_projection107]
  simpa using twistPoint107_exact_order

theorem seed6_projection107_coordinate :
    groupU (178 : F) 2
      ((233970423115425145549737651362517029924 / 107 : Nat) • twistSeed6) =
        some 215154098129284057249603159073175023533 := by
  rw [seed6_projection107]
  exact twistPoint107_coordinate

end Cryptopals.ConcreteChallenge60TwistProjection107
