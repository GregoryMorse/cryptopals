import SchoofPsi13RawSevenFractionMeaning
import SchoofPsi13ConverseLower
import SchoofPsi13RawScalarTwo
import SchoofPsi13RawScalarThree
import SchoofPsi13RawScalarFour

/-! Exact denominator formulas for the unreduced 2P, 3P, and 4P
    Jacobian computation. These hold at every point of the curve. -/
namespace Cryptopals.SchoofPsi13RawScalarDenominators

open Cryptopals.SchoofPsi13ScalarData (two three four)
open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi3 psi4)
open Cryptopals.SchoofPsi7PublishedBase (denote denote_add denote_neg)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem three_z_coefficients :
    three.z.timesY = sourceIntegerNeg field
      (sourceIntegerAdd field psi3 psi3) := by decide

theorem four_z_coefficients :
    four.z.timesY = sourceIntegerAdd field psi4 psi4 := by decide

theorem three_z_polynomial :
    denote three.z.timesY = -(2 : Polynomial (ZMod field)) * W.Ψ₃ := by
  rw [three_z_coefficients, denote_neg, denote_add,
    Cryptopals.SchoofPsi7PublishedBase.psi3_represents]
  ring

theorem four_z_polynomial :
    denote four.z.timesY = (2 : Polynomial (ZMod field)) * W.preΨ₄ := by
  rw [four_z_coefficients, denote_add,
    Cryptopals.SchoofPsi7PublishedBase.psi4_represents]
  ring

theorem two_z_at_curve {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :
    (Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y two).z =
      (2 : K) * y := by
  simp [Cryptopals.SchoofPsi13JacobianMeaning.denotePoint,
    Cryptopals.SchoofPsi13JacobianMeaning.denotePair,
    Cryptopals.SchoofIntegerCertificate.integerPairAt,
    Cryptopals.SchoofPsi13ScalarData.two,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty, map_ofNat]

theorem three_z_at_curve {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :
    (Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y three).z =
      -((2 : K) * (W.Ψ₃).eval₂ hom x) * y := by
  have h := congrArg (fun f : Polynomial (ZMod field) => f.eval₂ hom x)
    three_z_polynomial
  simp only [Polynomial.eval₂_mul, Polynomial.eval₂_neg,
    Polynomial.eval₂_ofNat] at h
  have zrep :
      (Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y three).z =
        (denote three.z.timesY).eval₂ hom x * y := by
    change (denote three.z.constant).eval₂ hom x +
      (denote three.z.timesY).eval₂ hom x * y = _
    rw [show three.z.constant = [] by rfl]
    simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  rw [zrep, h]
  ring

theorem four_z_at_curve {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :
    (Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y four).z =
      ((2 : K) * (W.preΨ₄).eval₂ hom x) * y := by
  have h := congrArg (fun f : Polynomial (ZMod field) => f.eval₂ hom x)
    four_z_polynomial
  simp only [Polynomial.eval₂_mul, Polynomial.eval₂_ofNat] at h
  have zrep :
      (Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y four).z =
        (denote four.z.timesY).eval₂ hom x * y := by
    change (denote four.z.constant).eval₂ hom x +
      (denote four.z.timesY).eval₂ hom x * y = _
    rw [show four.z.constant = [] by rfl]
    simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  rw [zrep, h]

end Cryptopals.SchoofPsi13RawScalarDenominators
