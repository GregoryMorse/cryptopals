import SchoofPsi17EightYSource
import SchoofPsi17EightYAlgebra
import SchoofPsi17EightYFinal

/-! The checked eighth-Y array denotes the literal unreduced source point. -/
namespace Cryptopals.SchoofPsi17EightYMeaning

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePoint)
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi17EightXData
open Cryptopals.SchoofPsi17EightYData (sourceY8 target)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi2 psi4Square)
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem source_eighth_y_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    (denotePoint hom x y (sourceDouble curveA four)).y =
      (denote sourceY8).eval₂ hom x := by
  let q4 := denotePoint hom x y four
  have x4 := Cryptopals.SchoofPsi17EightXMeaning.fourth_x_at_curve
    hom x y
  have y4 := Cryptopals.SchoofPsi17EightXMeaning.fourth_y_at_curve
    hom x y
  have z4 := Cryptopals.SchoofPsi17EightXMeaning.fourth_z_squared_at_curve
    hom x y curve
  change q4.x = _ at x4
  change q4.y = _ at y4
  change q4.z ^ 2 = _ at z4
  simp only [eval₂_mul] at z4
  have hm : (denote m).eval₂ hom x =
      3 * q4.x ^ 2 + hom (-95051 : ZMod field) * (q4.z ^ 2) ^ 2 := by
    rw [Cryptopals.SchoofPsi17EightYAlgebra.m_represents]
    simp only [eval₂_add, eval₂_mul, eval₂_pow, eval₂_ofNat,
      eval₂_C]
    rw [← x4, ← z4]
  have hs : (denote x4Y4Sq).eval₂ hom x = q4.x * q4.y ^ 2 := by
    rw [Cryptopals.SchoofPsi17EightYAlgebra.x4_y4_square_represents]
    simp only [eval₂_mul, eval₂_pow]
    rw [← x4, ← y4]
  have hy : (denote y4Sq).eval₂ hom x = q4.y ^ 2 := by
    rw [Cryptopals.SchoofPsi17EightYAlgebra.y4_square_represents]
    simp only [eval₂_pow]
    rw [← y4]
  have hp : (denote sourcePhi8).eval₂ hom x =
      (3 * q4.x ^ 2 + hom (-95051 : ZMod field) *
        (q4.z ^ 2) ^ 2) ^ 2 - 8 * q4.x * q4.y ^ 2 := by
    rw [Cryptopals.SchoofPsi17EightXFinal.source_phi8_represents]
    simp only [eval₂_sub, eval₂_add, eval₂_mul, eval₂_pow,
      eval₂_ofNat, eval₂_C]
    rw [← x4, ← y4, ← z4]
  have polynomial := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x)
    Cryptopals.SchoofPsi17EightYFinal.eighth_y_polynomial
  change (denote m * (4 * denote x4Y4Sq - denote sourcePhi8) -
      8 * (denote y4Sq * denote y4Sq)).eval₂ hom x =
        (denote sourceY8).eval₂ hom x at polynomial
  simp only [eval₂_sub, eval₂_mul, eval₂_ofNat] at polynomial
  rw [hm, hs, hp, hy] at polynomial
  have source := Cryptopals.SchoofPsi17EightYSource.eighth_y_source_at_curve
    hom x y curve
  change (denotePoint hom x y (sourceDouble curveA four)).y =
    (3 * q4.x ^ 2 + hom (-95051 : ZMod field) *
      (q4.z ^ 2) ^ 2) *
      (4 * q4.x * q4.y ^ 2 -
        ((3 * q4.x ^ 2 + hom (-95051 : ZMod field) *
          (q4.z ^ 2) ^ 2) ^ 2 - 2 * (4 * q4.x * q4.y ^ 2))) -
      8 * q4.y ^ 4 at source
  calc
    (denotePoint hom x y (sourceDouble curveA four)).y =
        (3 * q4.x ^ 2 + hom (-95051 : ZMod field) *
          (q4.z ^ 2) ^ 2) *
          (4 * q4.x * q4.y ^ 2 -
            ((3 * q4.x ^ 2 + hom (-95051 : ZMod field) *
              (q4.z ^ 2) ^ 2) ^ 2 - 2 * (4 * q4.x * q4.y ^ 2))) -
          8 * q4.y ^ 4 := source
    _ = (denote sourceY8).eval₂ hom x := by
      rw [← polynomial]
      ring

end Cryptopals.SchoofPsi17EightYMeaning
