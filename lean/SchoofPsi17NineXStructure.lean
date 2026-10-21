import SchoofPsi17NineZ
import SchoofPsi17EightXMeaning
import SchoofPsi13RawMeaning
import SchoofPsi13SourcePointBridge

/-! Express the literal unreduced 8P+P numerator with classical division
    polynomials, leaving only the eighth Y coordinate as a source value.
    This avoids expanding its degree-192 coefficient array in the kernel. -/
namespace Cryptopals.SchoofPsi17NineXStructure

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofProjective
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem eighth_cross_x_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    let raw8 := denotePoint hom x y (sourceDouble curveA four)
    raw8.x - x * raw8.z ^ 2 =
      -(W.preΨ (9 : ℤ)).eval₂ hom x *
        (W.preΨ (7 : ℤ)).eval₂ hom x := by
  let raw8 := denotePoint hom x y (sourceDouble curveA four)
  have x8 := Cryptopals.SchoofPsi17EightXMeaning.source_eighth_x_at_curve
    hom x y curve
  have z8 :=
    Cryptopals.SchoofPsi17EightXMeaning.source_eighth_squared_z_at_curve
      hom x y curve
  have phi : W.Φ (8 : ℤ) =
      X * W.ΨSq (8 : ℤ) -
        W.preΨ (9 : ℤ) * W.preΨ (7 : ℤ) := by
    simp only [WeierstrassCurve.Φ, Int.reduceAdd, Int.reduceSub,
      show Even (8 : ℤ) by decide, ↓reduceIte, _root_.mul_one]
  dsimp only
  rw [x8, z8, phi]
  simp only [Polynomial.eval₂_sub, Polynomial.eval₂_mul,
    Polynomial.eval₂_X]
  ring

theorem ninth_x_source_structure_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    let raw8 := denotePoint hom x y (sourceDouble curveA four)
    let raw9 := denotePoint hom x y
      (sourceAddDistinct origin (sourceDouble curveA four))
    raw9.x =
      (raw8.y -
        y * ((2 : K) * (W.preΨ (8 : ℤ)).eval₂ hom x * y) ^ 3) ^ 2 +
      ((W.preΨ (7 : ℤ)).eval₂ hom x *
        (W.preΨ (9 : ℤ)).eval₂ hom x) ^ 3 -
      2 * x * (W.ΨSq (8 : ℤ)).eval₂ hom x *
        ((W.preΨ (7 : ℤ)).eval₂ hom x *
          (W.preΨ (9 : ℤ)).eval₂ hom x) ^ 2 := by
  let raw8 := denotePoint hom x y (sourceDouble curveA four)
  let raw9 := denotePoint hom x y
    (sourceAddDistinct origin (sourceDouble curveA four))
  have source :=
    Cryptopals.SchoofPsi13RawMeaning.source_add_distinct_at_curve
      hom x y curve origin (sourceDouble curveA four)
  have originPoint :=
    Cryptopals.SchoofPsi13SourcePointBridge.origin_at_root hom x y
  change denotePoint hom x y origin = (⟨x, y, 1⟩ : Point K) at originPoint
  rw [originPoint] at source
  have sourceX := congrArg (fun p : Point K => p.x) source
  simp only [Cryptopals.SchoofProjective.addDistinct,
    Cryptopals.SchoofProjective.crossX,
    Cryptopals.SchoofProjective.crossY,
    one_pow, _root_.mul_one] at sourceX
  dsimp only
  change raw9.x =
    (raw8.y - y * raw8.z ^ 3) ^ 2 -
      (raw8.x - x * raw8.z ^ 2) ^ 3 -
      2 * ((x * raw8.z ^ 2) *
        (raw8.x - x * raw8.z ^ 2) ^ 2) at sourceX
  have cross := eighth_cross_x_at_curve hom x y curve
  have z8 := Cryptopals.SchoofPsi17EightZ.source_eighth_z_at_curve
    hom x y
  have z8sq :=
    Cryptopals.SchoofPsi17EightXMeaning.source_eighth_squared_z_at_curve
      hom x y curve
  change raw8.x - x * raw8.z ^ 2 = _ at cross
  change raw8.z = _ at z8
  change raw8.z ^ 2 = _ at z8sq
  rw [cross, z8sq, z8] at sourceX
  convert sourceX using 1
  ring

end Cryptopals.SchoofPsi17NineXStructure
