import SchoofPsi17NineRFactor
import SchoofPsi17EightYMeaning
import SchoofPsi17EightZ

/-! The checked Ψ₇ factor is the actual 8P+P Jacobian slope numerator. -/
namespace Cryptopals.SchoofPsi17NineRMeaning

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi2Square)
open Cryptopals.SchoofPsi17ClassicalData (eightCube)
open Cryptopals.SchoofPsi17EightYData (sourceY8)
open Cryptopals.SchoofPsi17NineRData (quotient)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem ninth_cross_y_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x)
    (twoNonzero : (2 : K) ≠ 0) :
    let raw8 := denotePoint hom x y (sourceDouble curveA four)
    raw8.y - y * raw8.z ^ 3 =
      (W.preΨ (7 : ℤ)).eval₂ hom x *
        (denote quotient).eval₂ hom x := by
  let raw8 := denotePoint hom x y (sourceDouble curveA four)
  have y8 := Cryptopals.SchoofPsi17EightYMeaning.source_eighth_y_at_curve
    hom x y curve
  have z8 := Cryptopals.SchoofPsi17EightZ.source_eighth_z_at_curve
    hom x y
  have p2 : (denote psi2Square).eval₂ hom x = (4 * y ^ 2) ^ 2 := by
    rw [Cryptopals.SchoofPsi7Published.psi2_square_represents,
      ← Cryptopals.SchoofPsi7PublishedBase.psi2_represents]
    simp only [eval₂_pow]
    rw [Cryptopals.SchoofPsi17EightXMeaning.psi2_at_curve
      hom x y curve]
  have identity := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x)
    Cryptopals.SchoofPsi17NineRFactor.slope_factor_polynomial
  simp only [eval₂_sub, eval₂_mul, eval₂_ofNat] at identity
  rw [Cryptopals.SchoofPsi17ClassicalFinal.eight_cube_represents,
    eval₂_pow, p2,
    Cryptopals.SchoofPsi7Published.published_psi7_represents_classical] at identity
  change raw8.y = _ at y8
  change raw8.z = _ at z8
  rw [← y8] at identity
  have doubled :
      (2 : K) * (raw8.y - y * raw8.z ^ 3) =
        2 * (W.preΨ (7 : ℤ)).eval₂ hom x *
          (denote quotient).eval₂ hom x := by
    rw [z8]
    convert identity using 1 <;> ring
  dsimp only
  exact mul_left_cancel₀ twoNonzero (by
    convert doubled using 1 <;> ring)

end Cryptopals.SchoofPsi17NineRMeaning
