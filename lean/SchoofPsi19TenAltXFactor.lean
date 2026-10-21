import SchoofPsi19TenAltStructure

/-! Algebraic factorization of the compact tenth-point X coordinate.
Only one bounded polynomial identity remains after the Ward cross relation. -/
namespace Cryptopals.SchoofPsi19TenAltXFactor

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (two four)
open Cryptopals.SchoofPsi17EightYData (sourceY8)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem universal_x_factor {R : Type*} [CommRing R]
    (s q e u v b d t6 t10 : R)
    (cross : v * s - u * q = -(t10 * t6 * s)) :
    s ^ 3 * (d - b * e ^ 3) ^ 2 -
      (v * s - u * q) ^ 3 -
        2 * (u * q) * (v * s - u * q) ^ 2 =
      s ^ 2 *
        (s * (d - b * e ^ 3) ^ 2 +
          s * (t10 * t6) ^ 3 -
            2 * (u * q) * (t10 * t6) ^ 2) := by
  rw [cross]
  ring

theorem source_tenth_x_factored_at_curve
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    let s := W.Ψ₂Sq.eval₂ hom x
    let q := (W.ΨSq (8 : ℤ)).eval₂ hom x
    let e := (W.preΨ (8 : ℤ)).eval₂ hom x
    let u := (W.Φ (2 : ℤ)).eval₂ hom x
    let b := (denote two.y.constant).eval₂ hom x
    let d := (denote sourceY8).eval₂ hom x
    let t6 := (W.preΨ (6 : ℤ)).eval₂ hom x
    let t10 := (W.preΨ (10 : ℤ)).eval₂ hom x
    (denotePoint hom x y
      (sourceAddDistinct two (sourceDouble curveA four))).x =
      s ^ 2 *
        (s * (d - b * e ^ 3) ^ 2 +
          s * (t10 * t6) ^ 3 -
            2 * (u * q) * (t10 * t6) ^ 2) := by
  let s := W.Ψ₂Sq.eval₂ hom x
  let q := (W.ΨSq (8 : ℤ)).eval₂ hom x
  let e := (W.preΨ (8 : ℤ)).eval₂ hom x
  let u := (W.Φ (2 : ℤ)).eval₂ hom x
  let v := (W.Φ (8 : ℤ)).eval₂ hom x
  let b := (denote two.y.constant).eval₂ hom x
  let d := (denote sourceY8).eval₂ hom x
  let t6 := (W.preΨ (6 : ℤ)).eval₂ hom x
  let t10 := (W.preΨ (10 : ℤ)).eval₂ hom x
  have source :=
    Cryptopals.SchoofPsi19TenAltStructure.source_tenth_x_at_curve
      hom x y curve
  change (denotePoint hom x y
    (sourceAddDistinct two (sourceDouble curveA four))).x =
      s ^ 3 * (d - b * e ^ 3) ^ 2 -
        (v * s - u * q) ^ 3 -
          2 * (u * q) * (v * s - u * q) ^ 2 at source
  have cross := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x)
    (Cryptopals.SchoofPsi19TenAltCross.two_eight_x_cross
      (-95051 : ZMod field) (11279326 : ZMod field))
  simp only [eval₂_sub, eval₂_mul, eval₂_neg] at cross
  simp only [WeierstrassCurve.ΨSq_two] at cross
  change v * s - u * q = -t10 * t6 * s at cross
  have crossGrouped : v * s - u * q = -(t10 * t6 * s) := by
    calc
      v * s - u * q = -t10 * t6 * s := cross
      _ = -(t10 * t6 * s) := by ring
  calc
    _ = s ^ 3 * (d - b * e ^ 3) ^ 2 -
          (v * s - u * q) ^ 3 -
            2 * (u * q) * (v * s - u * q) ^ 2 := source
    _ = _ := universal_x_factor s q e u v b d t6 t10 crossGrouped

end Cryptopals.SchoofPsi19TenAltXFactor
