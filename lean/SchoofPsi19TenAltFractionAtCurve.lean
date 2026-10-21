import SchoofPsi19TenAltXFactor
import SchoofPsi19TenAltZ
import SchoofPsi19TenAltFractionAlgebra

/-! The checked compact source has the classical tenth-point X fraction
as soon as the reduced coefficient identity is supplied. -/
namespace Cryptopals.SchoofPsi19TenAltFractionAtCurve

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

theorem source_tenth_classical_fraction
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x)
    (sNonzero : W.Ψ₂Sq.eval₂ hom x ≠ 0)
    (qNonzero : (W.ΨSq (8 : ℤ)).eval₂ hom x ≠ 0)
    (sixNonzero : (W.preΨ (6 : ℤ)).eval₂ hom x ≠ 0)
    (tenNonzero : (W.preΨ (10 : ℤ)).eval₂ hom x ≠ 0)
    (reduced :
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
        phi * t6 ^ 2 * q) :
    let raw10 := denotePoint hom x y
      (sourceAddDistinct two (sourceDouble curveA four))
    raw10.x / raw10.z ^ 2 =
      (W.Φ (10 : ℤ)).eval₂ hom x /
        (W.ΨSq (10 : ℤ)).eval₂ hom x := by
  let s := W.Ψ₂Sq.eval₂ hom x
  let q := (W.ΨSq (8 : ℤ)).eval₂ hom x
  let e := (W.preΨ (8 : ℤ)).eval₂ hom x
  let u := (W.Φ (2 : ℤ)).eval₂ hom x
  let b := (denote two.y.constant).eval₂ hom x
  let d := (denote sourceY8).eval₂ hom x
  let t6 := (W.preΨ (6 : ℤ)).eval₂ hom x
  let t10 := (W.preΨ (10 : ℤ)).eval₂ hom x
  let phi := (W.Φ (10 : ℤ)).eval₂ hom x
  let raw10 := denotePoint hom x y
    (sourceAddDistinct two (sourceDouble curveA four))
  have xFormula :=
    Cryptopals.SchoofPsi19TenAltXFactor.source_tenth_x_factored_at_curve
      hom x y curve
  have zFormula :=
    Cryptopals.SchoofPsi19TenAltZ.source_tenth_z_at_curve
      hom x y curve
  change raw10.x = s ^ 2 *
    (s * (d - b * e ^ 3) ^ 2 +
      s * (t10 * t6) ^ 3 -
        2 * (u * q) * (t10 * t6) ^ 2) at xFormula
  change raw10.z = -(t10 * t6 * s) * (2 * y) * (2 * e * y)
    at zFormula
  have sValue : s = 4 * y ^ 2 := by
    change W.Ψ₂Sq.eval₂ hom x = _
    rw [← Cryptopals.SchoofPsi7PublishedBase.psi2_represents]
    exact Cryptopals.SchoofPsi17EightXMeaning.psi2_at_curve
      hom x y curve
  have square2 : s = (2 * y) ^ 2 := by rw [sValue]; ring
  have square8 : q = e ^ 2 * s := by
    change (W.ΨSq (8 : ℤ)).eval₂ hom x =
      (W.preΨ (8 : ℤ)).eval₂ hom x ^ 2 * W.Ψ₂Sq.eval₂ hom x
    simp only [WeierstrassCurve.ΨSq,
      show Even (8 : ℤ) by decide, ↓reduceIte,
      eval₂_mul, eval₂_pow]
  have denominator : (W.ΨSq (10 : ℤ)).eval₂ hom x =
      t10 ^ 2 * s := by
    change (W.ΨSq (10 : ℤ)).eval₂ hom x =
      (W.preΨ (10 : ℤ)).eval₂ hom x ^ 2 * W.Ψ₂Sq.eval₂ hom x
    simp only [WeierstrassCurve.ΨSq,
      show Even (10 : ℤ) by decide, ↓reduceIte,
      eval₂_mul, eval₂_pow]
  have fraction :=
    Cryptopals.SchoofPsi19TenAltFractionAlgebra.factored_x_implies_classical_fraction
        s q e u b d t6 t10 phi y square2 square8
        reduced sNonzero qNonzero sixNonzero tenNonzero
  change
    (s ^ 2 *
      (s * (d - b * e ^ 3) ^ 2 + s * (t10 * t6) ^ 3 -
        2 * (u * q) * (t10 * t6) ^ 2)) /
      (-(t10 * t6 * s) * (2 * y) * (2 * e * y)) ^ 2 =
        phi / (t10 ^ 2 * s) at fraction
  calc
    raw10.x / raw10.z ^ 2 =
      (s ^ 2 *
        (s * (d - b * e ^ 3) ^ 2 + s * (t10 * t6) ^ 3 -
          2 * (u * q) * (t10 * t6) ^ 2)) /
        (-(t10 * t6 * s) * (2 * y) * (2 * e * y)) ^ 2 := by
          rw [xFormula, zFormula]
    _ = phi / (t10 ^ 2 * s) := fraction
    _ = _ := by rw [denominator]

end Cryptopals.SchoofPsi19TenAltFractionAtCurve
