import SchoofPsi17NineXStructure
import SchoofPsi17NineRMeaning
import SchoofPsi17NineXClassicalPolynomial

/-! Connect the checked degree-144 certificate to the actual unreduced
    Jacobian addition 8P + P. -/
namespace Cryptopals.SchoofPsi17NineXMeaning

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi17NineRData (quotient)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem source_ninth_x_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x)
    (twoNonzero : (2 : K) ≠ 0) :
    (denotePoint hom x y
      (sourceAddDistinct origin (sourceDouble curveA four))).x =
      (W.Φ (9 : ℤ)).eval₂ hom x *
        (W.preΨ (7 : ℤ)).eval₂ hom x ^ 2 *
          (W.ΨSq (8 : ℤ)).eval₂ hom x := by
  let raw8 := denotePoint hom x y (sourceDouble curveA four)
  let raw9 := denotePoint hom x y
    (sourceAddDistinct origin (sourceDouble curveA four))
  let a := (W.preΨ (7 : ℤ)).eval₂ hom x
  let b := (W.preΨ (9 : ℤ)).eval₂ hom x
  let c := (W.ΨSq (8 : ℤ)).eval₂ hom x
  let t := (denote quotient).eval₂ hom x
  let phi := (W.Φ (9 : ℤ)).eval₂ hom x
  have source := Cryptopals.SchoofPsi17NineXStructure.ninth_x_source_structure_at_curve
    hom x y curve
  have factor := Cryptopals.SchoofPsi17NineRMeaning.ninth_cross_y_at_curve
    hom x y curve twoNonzero
  have z8 := Cryptopals.SchoofPsi17EightZ.source_eighth_z_at_curve
    hom x y
  change raw8.y - y * raw8.z ^ 3 = a * t at factor
  change raw8.z = _ at z8
  rw [z8] at factor
  change raw9.x =
    (raw8.y - y * ((2 : K) *
      (W.preΨ (8 : ℤ)).eval₂ hom x * y) ^ 3) ^ 2 +
    (a * b) ^ 3 - 2 * x * c * (a * b) ^ 2 at source
  rw [factor] at source
  have polynomial := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x)
    Cryptopals.SchoofPsi17NineXClassicalPolynomial.ninth_x_classical_polynomial
  simp only [eval₂_sub, eval₂_add, eval₂_mul, eval₂_pow,
    eval₂_ofNat, eval₂_X] at polynomial
  change t * t + a * b ^ 3 - 2 * x * c * b ^ 2 = phi * c at polynomial
  change raw9.x = phi * a ^ 2 * c
  calc
    raw9.x = (a * t) ^ 2 + (a * b) ^ 3 -
        2 * x * c * (a * b) ^ 2 := source
    _ = a ^ 2 * (t * t + a * b ^ 3 - 2 * x * c * b ^ 2) := by ring
    _ = a ^ 2 * (phi * c) := by rw [polynomial]
    _ = phi * a ^ 2 * c := by ring

end Cryptopals.SchoofPsi17NineXMeaning
