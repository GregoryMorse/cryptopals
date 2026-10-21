import SchoofPsi17EightXMeaning
import SchoofPsi13RawMeaning
import SchoofPsi13SourcePointBridge

/-! The unreduced source path 8P + P has Z proportional to
    y·Ψ₇·Ψ₈·Ψ₉. The nonzero Ψ₇ premise is addressed separately. -/
namespace Cryptopals.SchoofPsi17NineZ

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem source_ninth_z_at_curve
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    (denotePoint hom x y
      (sourceAddDistinct origin (sourceDouble curveA four))).z =
      -(W.preΨ (9 : ℤ)).eval₂ hom x *
        (W.preΨ (7 : ℤ)).eval₂ hom x *
        ((2 : K) * (W.preΨ (8 : ℤ)).eval₂ hom x * y) := by
  let raw8 := denotePoint hom x y (sourceDouble curveA four)
  have source := congrArg Cryptopals.SchoofProjective.Point.z
    (Cryptopals.SchoofPsi13RawMeaning.source_add_distinct_at_curve
      hom x y curve origin (sourceDouble curveA four))
  have original :=
    Cryptopals.SchoofPsi13SourcePointBridge.origin_at_root hom x y
  change denotePoint hom x y origin =
    (⟨x, y, 1⟩ : Cryptopals.SchoofProjective.Point K) at original
  have x8 := Cryptopals.SchoofPsi17EightXMeaning.source_eighth_x_at_curve
    hom x y curve
  have z8sq :=
    Cryptopals.SchoofPsi17EightXMeaning.source_eighth_squared_z_at_curve
      hom x y curve
  have z8 := Cryptopals.SchoofPsi17EightZ.source_eighth_z_at_curve
    hom x y
  have phi : (W.Φ (8 : ℤ)).eval₂ hom x =
      x * (W.ΨSq (8 : ℤ)).eval₂ hom x -
        (W.preΨ (9 : ℤ)).eval₂ hom x *
          (W.preΨ (7 : ℤ)).eval₂ hom x := by
    simp only [WeierstrassCurve.Φ,
      show Even (8 : ℤ) by decide, ↓reduceIte,
      Int.reduceAdd, Int.reduceSub, _root_.mul_one,
      Polynomial.eval₂_sub, Polynomial.eval₂_mul,
      Polynomial.eval₂_X]
  change raw8.x = _ at x8
  change raw8.z ^ 2 = _ at z8sq
  change raw8.z = _ at z8
  rw [original] at source
  simp only [Cryptopals.SchoofProjective.addDistinct,
    Cryptopals.SchoofProjective.crossX,
    one_pow, _root_.mul_one] at source
  change _ = (raw8.x - x * raw8.z ^ 2) * raw8.z at source
  rw [x8, z8sq, phi, z8] at source
  convert source using 1
  ring

end Cryptopals.SchoofPsi17NineZ
