import SchoofPsi17SevenCoprime
import SchoofPsi17SevenSource
import SchoofPsi17NineZ
import SchoofPsi17LowerRoot

/-! Ψ₇ cannot vanish at a Ψ₁₇ root, so the literal 8P + P source
    addition has a finite result over every extension field. -/
namespace Cryptopals.SchoofPsi17SevenRoot

open Cryptopals.SchoofPsi17SevenData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem coefficients_represents :
    denote coefficients = W.preΨ (17 : ℤ) := by
  rw [coefficients_eq_classical,
    Cryptopals.SchoofPsi17ClassicalFinal.published_psi17_represents_classical]

theorem seven_represents :
    denote lowerProduct = W.preΨ (7 : ℤ) := by
  rw [Cryptopals.SchoofPsi17SevenSource.checked,
    Cryptopals.SchoofPsi7Published.published_psi7_represents_classical]

theorem seven_nonzero_at_root
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x : K)
    (root : (W.preΨ (17 : ℤ)).eval₂ hom x = 0) :
    (W.preΨ (7 : ℤ)).eval₂ hom x ≠ 0 := by
  have coefficientZero : (denote coefficients).eval₂ hom x = 0 := by
    rw [coefficients_represents]
    exact root
  change (fromCoefficients (castCoefficients field coefficients)).eval₂ hom x = 0
    at coefficientZero
  have bezout := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x) Cryptopals.SchoofPsi17SevenCoprime.polynomial_bezout
  intro zero
  have sevenZero : (denote lowerProduct).eval₂ hom x = 0 := by
    rw [seven_represents]
    exact zero
  change (fromCoefficients (castCoefficients field lowerProduct)).eval₂ hom x = 0
    at sevenZero
  simp only [Cryptopals.SchoofPsi17SevenData.bezoutSum,
    Polynomial.eval₂_add, Polynomial.eval₂_mul,
    Polynomial.eval₂_one] at bezout
  rw [coefficientZero, sevenZero] at bezout
  simp at bezout

theorem ninth_source_finite_at_root
    {K : Type*} [Field K] [DecidableEq K]
    (hom : ZMod field →+* K) (x y : K)
    (root : (W.preΨ (17 : ℤ)).eval₂ hom x = 0)
    (twoNonzero : (2 : K) ≠ 0)
    (yNonzero : y ≠ 0)
    (curve : y * y =
      (denote [11279326, -95051, 0, 1]).eval₂ hom x) :
    (Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y
      (Cryptopals.SchoofPsi13RawSource.sourceAddDistinct
        Cryptopals.SchoofPsi13RawSource.origin
        (Cryptopals.SchoofPsi13RawSource.sourceDouble
          Cryptopals.SchoofPsi13RawSource.curveA
          Cryptopals.SchoofPsi13ScalarData.four))).z ≠ 0 := by
  have seven := seven_nonzero_at_root hom x root
  obtain ⟨eight, nine⟩ :=
    Cryptopals.SchoofPsi17LowerRoot.lower_factors_nonzero_at_root
      hom x root
  rw [Cryptopals.SchoofPsi17NineZ.source_ninth_z_at_curve hom x y curve]
  exact mul_ne_zero
    (mul_ne_zero (neg_ne_zero.mpr nine) seven)
    (mul_ne_zero (mul_ne_zero twoNonzero eight) yNonzero)

end Cryptopals.SchoofPsi17SevenRoot
