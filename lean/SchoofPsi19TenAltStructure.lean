import SchoofPsi19TenAltZ
import SchoofPsi17EightYMeaning

/-! The literal 2P + 8P X numerator in compact field coordinates.
The remaining polynomial coefficient certificate will connect this
expression to Φ₁₀ times its common projective factor. -/
namespace Cryptopals.SchoofPsi19TenAltStructure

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

theorem second_y_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :
    (denotePoint hom x y two).y =
      (denote two.y.constant).eval₂ hom x := by
  change (denote two.y.constant).eval₂ hom x +
    (denote two.y.timesY).eval₂ hom x * y = _
  rw [show two.y.timesY = [] by rfl]
  simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
    fromCoefficients_empty]

theorem second_x_constant_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    (denote two.x.constant).eval₂ hom x =
      (W.Φ (2 : ℤ)).eval₂ hom x := by
  have h := Cryptopals.SchoofPsi19TenAltSecond.second_x_at_curve
    hom x y curve
  change (denote two.x.constant).eval₂ hom x +
    (denote two.x.timesY).eval₂ hom x * y = _ at h
  rw [show two.x.timesY = [] by rfl] at h
  simpa [denote, Cryptopals.SchoofIntBridge.castCoefficients,
    fromCoefficients_empty] using h

theorem source_tenth_x_at_curve
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    let s := W.Ψ₂Sq.eval₂ hom x
    let q := (W.ΨSq (8 : ℤ)).eval₂ hom x
    let e := (W.preΨ (8 : ℤ)).eval₂ hom x
    let u := (W.Φ (2 : ℤ)).eval₂ hom x
    let v := (W.Φ (8 : ℤ)).eval₂ hom x
    let b := (denote two.y.constant).eval₂ hom x
    let d := (denote sourceY8).eval₂ hom x
    let h := v * s - u * q
    (denotePoint hom x y
      (sourceAddDistinct two (sourceDouble curveA four))).x =
        s ^ 3 * (d - b * e ^ 3) ^ 2 - h ^ 3 -
          2 * (u * q) * h ^ 2 := by
  let raw2 := denotePoint hom x y two
  let raw8 := denotePoint hom x y (sourceDouble curveA four)
  let raw10 := denotePoint hom x y
    (sourceAddDistinct two (sourceDouble curveA four))
  let s := W.Ψ₂Sq.eval₂ hom x
  let q := (W.ΨSq (8 : ℤ)).eval₂ hom x
  let e := (W.preΨ (8 : ℤ)).eval₂ hom x
  let u := (W.Φ (2 : ℤ)).eval₂ hom x
  let v := (W.Φ (8 : ℤ)).eval₂ hom x
  let b := (denote two.y.constant).eval₂ hom x
  let d := (denote sourceY8).eval₂ hom x
  let h := v * s - u * q
  have source := congrArg Cryptopals.SchoofProjective.Point.x
    (Cryptopals.SchoofPsi13RawMeaning.source_add_distinct_at_curve
      hom x y curve two (sourceDouble curveA four))
  simp only [Cryptopals.SchoofProjective.addDistinct,
    Cryptopals.SchoofProjective.crossX,
    Cryptopals.SchoofProjective.crossY] at source
  have x2 := Cryptopals.SchoofPsi19TenAltSecond.second_x_at_curve
    hom x y curve
  have z2sq :=
    Cryptopals.SchoofPsi19TenAltSecond.second_z_squared_at_curve
      hom x y curve
  have y2 := second_y_at_curve hom x y
  have z2 := Cryptopals.SchoofPsi13RawScalarDenominators.two_z_at_curve
    hom x y
  have x8 := Cryptopals.SchoofPsi17EightXMeaning.source_eighth_x_at_curve
    hom x y curve
  have z8sq :=
    Cryptopals.SchoofPsi17EightXMeaning.source_eighth_squared_z_at_curve
      hom x y curve
  have y8 := Cryptopals.SchoofPsi17EightYMeaning.source_eighth_y_at_curve
    hom x y curve
  have z8 := Cryptopals.SchoofPsi17EightZ.source_eighth_z_at_curve
    hom x y
  have sEq : s = 4 * y ^ 2 := by
    change W.Ψ₂Sq.eval₂ hom x = _
    rw [← Cryptopals.SchoofPsi7PublishedBase.psi2_represents]
    exact Cryptopals.SchoofPsi17EightXMeaning.psi2_at_curve
      hom x y curve
  change raw2.x = u at x2
  simp only [WeierstrassCurve.ΨSq_two] at z2sq
  change raw2.z ^ 2 = s at z2sq
  change raw2.y = b at y2
  change raw2.z = (2 : K) * y at z2
  change raw8.x = v at x8
  change raw8.z ^ 2 = q at z8sq
  change raw8.y = d at y8
  change raw8.z = (2 : K) * e * y at z8
  change raw10.x = _ at source
  change raw10.x = _
  rw [source, x2, z2sq, y2, z2, x8, z8sq, y8, z8]
  change _ = s ^ 3 * (d - b * e ^ 3) ^ 2 -
    (v * s - u * q) ^ 3 - 2 * (u * q) * (v * s - u * q) ^ 2
  rw [sEq]
  ring

end Cryptopals.SchoofPsi19TenAltStructure
