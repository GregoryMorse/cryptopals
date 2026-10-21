import SchoofPsi17EightXFinal
import SchoofPsi13RawMeaning
import SchoofPsi13RawScalarDenominators

/-! The checked polynomial Φ₈ identity is the actual X-coordinate of
    the unreduced source doubling from 4P to 8P. -/
namespace Cryptopals.SchoofPsi17EightXMeaning

open Cryptopals.SchoofPsi13RawSource
open Cryptopals.SchoofPsi13JacobianMeaning (denotePair denotePoint)
open Cryptopals.SchoofPsi13ScalarData (four)
open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi2 psi4Square)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem fourth_x_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :
    (denotePoint hom x y four).x =
      (denote four.x.constant).eval₂ hom x := by
  change (denote four.x.constant).eval₂ hom x +
    (denote four.x.timesY).eval₂ hom x * y = _
  rw [show four.x.timesY = [] by rfl]
  simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
    fromCoefficients_empty]

theorem fourth_y_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :
    (denotePoint hom x y four).y =
      (denote four.y.constant).eval₂ hom x := by
  change (denote four.y.constant).eval₂ hom x +
    (denote four.y.timesY).eval₂ hom x * y = _
  rw [show four.y.timesY = [] by rfl]
  simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
    fromCoefficients_empty]

theorem psi2_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    (denote psi2).eval₂ hom x = 4 * y ^ 2 := by
  have fourCubic : denote psi2 =
      (4 : Polynomial (ZMod field)) *
        denote [11279326, -95051, 0, 1] := by
    simp [denote, psi2, Cryptopals.SchoofIntBridge.castCoefficients,
      fromCoefficients_cons, fromCoefficients_empty,
      Polynomial.C_ofNat]
    ring
  rw [fourCubic, Polynomial.eval₂_mul,
    Polynomial.eval₂_ofNat, ← curve]
  ring

theorem fourth_z_squared_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    (denotePoint hom x y four).z ^ 2 =
      (denote psi4Square * denote psi2).eval₂ hom x := by
  rw [Cryptopals.SchoofPsi13RawScalarDenominators.four_z_at_curve,
    Polynomial.eval₂_mul,
    Cryptopals.SchoofPsi7Published.psi4_square_represents,
    Polynomial.eval₂_pow,
    ← Cryptopals.SchoofPsi7PublishedBase.psi4_represents]
  have h := psi2_at_curve hom x y curve
  rw [h]
  ring

theorem source_eighth_x_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    (denotePoint hom x y (sourceDouble curveA four)).x =
      (W.Φ (8 : ℤ)).eval₂ hom x := by
  let q := denotePoint hom x y four
  have source := Cryptopals.SchoofPsi13RawMeaning.source_double_at_curve
    hom x y curve curveA four
  have a : denotePair hom x y curveA =
      hom (-95051 : ZMod field) :=
    Cryptopals.SchoofPsi13JacobianMeaning.scalar_at_root
      hom x y (-95051)
  have x4 := fourth_x_at_curve hom x y
  have y4 := fourth_y_at_curve hom x y
  have z4 := fourth_z_squared_at_curve hom x y curve
  have polynomial := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x)
    Cryptopals.SchoofPsi17EightXFinal.eighth_x_polynomial
  simp only [Polynomial.eval₂_sub, Polynomial.eval₂_add,
    Polynomial.eval₂_mul, Polynomial.eval₂_pow,
    Polynomial.eval₂_ofNat, Polynomial.eval₂_C] at polynomial
  change q.x = _ at x4
  change q.y = _ at y4
  change q.z ^ 2 = _ at z4
  simp only [Polynomial.eval₂_mul] at z4
  rw [← x4, ← y4, ← z4] at polynomial
  have xDouble :
      (denotePoint hom x y (sourceDouble curveA four)).x =
        (3 * q.x ^ 2 + hom (-95051 : ZMod field) *
          (q.z ^ 2) ^ 2) ^ 2 -
          8 * q.x * q.y ^ 2 := by
    rw [source, a]
    simp only [Cryptopals.SchoofProjective.double]
    ring
  exact xDouble.trans polynomial

theorem source_eighth_squared_z_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    (denotePoint hom x y (sourceDouble curveA four)).z ^ 2 =
      (W.ΨSq (8 : ℤ)).eval₂ hom x := by
  rw [Cryptopals.SchoofPsi17EightZ.source_eighth_z_at_curve,
    WeierstrassCurve.ΨSq]
  simp only [show Even (8 : ℤ) by decide, ↓reduceIte,
    Polynomial.eval₂_mul, Polynomial.eval₂_pow]
  have psi2 := psi2_at_curve hom x y curve
  have psi2Rep := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x)
    Cryptopals.SchoofPsi7PublishedBase.psi2_represents
  rw [← psi2Rep, psi2]
  ring

theorem source_eighth_fraction_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    let raw := denotePoint hom x y (sourceDouble curveA four)
    raw.x / raw.z ^ 2 =
      (W.Φ (8 : ℤ)).eval₂ hom x /
        (W.ΨSq (8 : ℤ)).eval₂ hom x := by
  dsimp only
  rw [source_eighth_x_at_curve hom x y curve,
    source_eighth_squared_z_at_curve hom x y curve]

end Cryptopals.SchoofPsi17EightXMeaning
