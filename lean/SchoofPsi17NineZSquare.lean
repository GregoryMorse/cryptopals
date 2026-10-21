import SchoofPsi17NineZ

/-! The literal 9P denominator has the expected classical squared factor. -/
namespace Cryptopals.SchoofPsi17NineZSquare

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem source_ninth_squared_z_at_curve
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    (denotePoint hom x y
      (sourceAddDistinct origin (sourceDouble curveA four))).z ^ 2 =
      (W.preΨ (9 : ℤ)).eval₂ hom x ^ 2 *
        (W.preΨ (7 : ℤ)).eval₂ hom x ^ 2 *
          (W.ΨSq (8 : ℤ)).eval₂ hom x := by
  let raw8 := denotePoint hom x y (sourceDouble curveA four)
  let raw9 := denotePoint hom x y
    (sourceAddDistinct origin (sourceDouble curveA four))
  let a := (W.preΨ (7 : ℤ)).eval₂ hom x
  let b := (W.preΨ (9 : ℤ)).eval₂ hom x
  let c := (W.ΨSq (8 : ℤ)).eval₂ hom x
  have z9 := Cryptopals.SchoofPsi17NineZ.source_ninth_z_at_curve
    hom x y curve
  have z8 := Cryptopals.SchoofPsi17EightZ.source_eighth_z_at_curve
    hom x y
  have z8sq :=
    Cryptopals.SchoofPsi17EightXMeaning.source_eighth_squared_z_at_curve
      hom x y curve
  change raw8.z = _ at z8
  change raw8.z ^ 2 = c at z8sq
  have factor :
      ((2 : K) * (W.preΨ (8 : ℤ)).eval₂ hom x * y) ^ 2 = c := by
    rw [← z8]
    exact z8sq
  have z9' : raw9.z = -(b * a) *
      ((2 : K) * (W.preΨ (8 : ℤ)).eval₂ hom x * y) := by
    convert z9 using 1 <;> ring
  change raw9.z ^ 2 = b ^ 2 * a ^ 2 * c
  rw [z9']
  calc
    (-(b * a) * ((2 : K) *
        (W.preΨ (8 : ℤ)).eval₂ hom x * y)) ^ 2 =
      b ^ 2 * a ^ 2 *
        ((2 : K) * (W.preΨ (8 : ℤ)).eval₂ hom x * y) ^ 2 := by ring
    _ = b ^ 2 * a ^ 2 * c := by rw [factor]

end Cryptopals.SchoofPsi17NineZSquare
