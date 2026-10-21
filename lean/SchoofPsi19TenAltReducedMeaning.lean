import SchoofPsi19TenAltReducedCoreFinal
import SchoofPsi19TenAltFractionAlgebra
import SchoofPsi19TenAltStructure
import SchoofPsi17NineSquareMeaning

/-! Interpret the bounded cube, slope, and core certificates as the
classical tenth-point X identity on the published curve. -/
namespace Cryptopals.SchoofPsi19TenAltReducedMeaning

open Cryptopals.SchoofPsi19TenAltReducedData
open Cryptopals.SchoofPsi13ScalarData (two)
open Cryptopals.SchoofPsi17EightYData (sourceY8)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem cube_represents :
    denote eCube = W.preΨ (8 : ℤ) ^ 3 := by
  have square :
      denote Cryptopals.SchoofPsi17EightXData.psi8Sq =
        denote Cryptopals.SchoofPsi13ClassicalData.psi8 *
          denote Cryptopals.SchoofPsi13ClassicalData.psi8 := by
    rw [← Cryptopals.SchoofPsi17EightXStep11.checked,
      Cryptopals.SchoofPsi7PublishedBase.denote_mul]
  rw [Cryptopals.SchoofPsi19TenAltReducedCubeFinal.checked,
    square,
    Cryptopals.SchoofPsi13ClassicalFinal.published_psi8_represents_classical]
  ring

theorem slope_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x : K) :
    let e := (W.preΨ (8 : ℤ)).eval₂ hom x
    let b := (denote two.y.constant).eval₂ hom x
    let d := (denote sourceY8).eval₂ hom x
    let t6 := (W.preΨ (6 : ℤ)).eval₂ hom x
    let l := (denote slopeFactor).eval₂ hom x
    d - b * e ^ 3 = t6 * l := by
  have h := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x)
    Cryptopals.SchoofPsi19TenAltReducedSlopeFinal.checked
  simp only [eval₂_sub, eval₂_mul] at h
  rw [cube_represents,
    Cryptopals.SchoofPsi11Classical.published_psi6_represents_classical]
    at h
  simp only [eval₂_pow] at h
  exact h

theorem core_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    let s := W.Ψ₂Sq.eval₂ hom x
    let q := (W.ΨSq (8 : ℤ)).eval₂ hom x
    let u := (W.Φ (2 : ℤ)).eval₂ hom x
    let t6 := (W.preΨ (6 : ℤ)).eval₂ hom x
    let t10 := (W.preΨ (10 : ℤ)).eval₂ hom x
    let phi := (W.Φ (10 : ℤ)).eval₂ hom x
    let l := (denote slopeFactor).eval₂ hom x
    s * l ^ 2 + s * t10 ^ 3 * t6 -
      2 * (u * q) * t10 ^ 2 = phi * q := by
  have h := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x)
    Cryptopals.SchoofPsi19TenAltReducedCoreFinal.checked
  simp only [eval₂_add, eval₂_sub, eval₂_mul, eval₂_pow,
    eval₂_ofNat] at h
  rw [Cryptopals.SchoofPsi7PublishedBase.psi2_represents,
    Cryptopals.SchoofPsi19ClassicalFinal.ten_cube_represents,
    Cryptopals.SchoofPsi11Classical.published_psi6_represents_classical,
    Cryptopals.SchoofPsi17NineSquareMeaning.psi8_sq_psi2_represents,
    Cryptopals.SchoofPsi19ClassicalFinal.ten_square_represents,
    Cryptopals.SchoofPsi19TenAltPhiFinal.phi10_represents,
    Cryptopals.SchoofPsi19TenAltStructure.second_x_constant_at_curve
      hom x y curve] at h
  simp only [eval₂_pow, eval₂_mul] at h
  convert h using 1 <;> ring

theorem reduced_at_curve
    {K : Type*} [Field K]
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
    let phi := (W.Φ (10 : ℤ)).eval₂ hom x
    s * (d - b * e ^ 3) ^ 2 +
      s * (t10 * t6) ^ 3 -
        2 * (u * q) * (t10 * t6) ^ 2 =
      phi * t6 ^ 2 * q := by
  let s := W.Ψ₂Sq.eval₂ hom x
  let q := (W.ΨSq (8 : ℤ)).eval₂ hom x
  let e := (W.preΨ (8 : ℤ)).eval₂ hom x
  let u := (W.Φ (2 : ℤ)).eval₂ hom x
  let b := (denote two.y.constant).eval₂ hom x
  let d := (denote sourceY8).eval₂ hom x
  let t6 := (W.preΨ (6 : ℤ)).eval₂ hom x
  let t10 := (W.preΨ (10 : ℤ)).eval₂ hom x
  let phi := (W.Φ (10 : ℤ)).eval₂ hom x
  let l := (denote slopeFactor).eval₂ hom x
  have slope := slope_at_curve hom x
  have core := core_at_curve hom x y curve
  change d - b * e ^ 3 = t6 * l at slope
  change s * l ^ 2 + s * t10 ^ 3 * t6 -
    2 * (u * q) * t10 ^ 2 = phi * q at core
  exact
    Cryptopals.SchoofPsi19TenAltFractionAlgebra.factored_core_implies_reduced
      s q u (d - b * e ^ 3) l t6 t10 phi slope core

end Cryptopals.SchoofPsi19TenAltReducedMeaning
