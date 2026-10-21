import SchoofPsi19TenAltCross
import SchoofPsi19TenAltSecond
import SchoofPsi17EightZ

/-! The literal 2P + 8P Jacobian addition has a compact Ψ₁₀ Ψ₆
Z-factor, over every extension field point of the curve. -/
namespace Cryptopals.SchoofPsi19TenAltZ

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (two four)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem second_eighth_cross_x_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    let raw2 := denotePoint hom x y two
    let raw8 := denotePoint hom x y (sourceDouble curveA four)
    raw8.x * raw2.z ^ 2 - raw2.x * raw8.z ^ 2 =
      -((W.preΨ (10 : ℤ)).eval₂ hom x *
        (W.preΨ (6 : ℤ)).eval₂ hom x *
          W.Ψ₂Sq.eval₂ hom x) := by
  have x2 := SchoofPsi19TenAltSecond.second_x_at_curve hom x y curve
  have z2 := SchoofPsi19TenAltSecond.second_z_squared_at_curve
    hom x y curve
  have x8 := Cryptopals.SchoofPsi17EightXMeaning.source_eighth_x_at_curve
    hom x y curve
  have z8 :=
    Cryptopals.SchoofPsi17EightXMeaning.source_eighth_squared_z_at_curve
      hom x y curve
  have cross := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x)
    (SchoofPsi19TenAltCross.two_eight_x_cross
      (-95051 : ZMod field) (11279326 : ZMod field))
  simp only [eval₂_sub, eval₂_mul, eval₂_neg] at cross
  dsimp only
  rw [x2, z2, x8, z8]
  convert cross using 1; ring

theorem source_tenth_z_at_curve
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    let raw8 := sourceDouble curveA four
    (denotePoint hom x y (sourceAddDistinct two raw8)).z =
      -((W.preΨ (10 : ℤ)).eval₂ hom x *
          (W.preΨ (6 : ℤ)).eval₂ hom x *
            W.Ψ₂Sq.eval₂ hom x) *
        ((2 : K) * y) *
          ((2 : K) * (W.preΨ (8 : ℤ)).eval₂ hom x * y) := by
  let raw2 := denotePoint hom x y two
  let raw8 := denotePoint hom x y (sourceDouble curveA four)
  have source := congrArg Cryptopals.SchoofProjective.Point.z
    (Cryptopals.SchoofPsi13RawMeaning.source_add_distinct_at_curve
      hom x y curve two (sourceDouble curveA four))
  simp only [Cryptopals.SchoofProjective.addDistinct,
    Cryptopals.SchoofProjective.crossX] at source
  change _ =
    (raw8.x * raw2.z ^ 2 - raw2.x * raw8.z ^ 2) *
      raw2.z * raw8.z at source
  have cross := second_eighth_cross_x_at_curve hom x y curve
  change raw8.x * raw2.z ^ 2 - raw2.x * raw8.z ^ 2 = _ at cross
  have z2 := Cryptopals.SchoofPsi13RawScalarDenominators.two_z_at_curve
    hom x y
  have z8 := Cryptopals.SchoofPsi17EightZ.source_eighth_z_at_curve
    hom x y
  change raw2.z = _ at z2
  change raw8.z = _ at z8
  rw [cross, z2, z8] at source
  exact source

end Cryptopals.SchoofPsi19TenAltZ
