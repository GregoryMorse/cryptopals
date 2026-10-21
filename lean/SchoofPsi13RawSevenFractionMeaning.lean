import SchoofPsi13RawSevenFractionFinal
import SchoofPsi13RawSevenFractionStep0
import SchoofPsi13RawSevenFractionStep1
import SchoofPsi13RawSevenFractionStep2
import SchoofPsi13RawSevenFractionStep3
import SchoofPsi13RawSevenFractionStep4
import SchoofPsi13ClassicalFinal
import SchoofPsi13JacobianMeaning
import SchoofPsi13RawSevenQStep0
import SchoofPsi13RawSevenQStep1
import SchoofPsi13RawSevenQStep2
import SchoofPsi13RawSevenQStep3

/-! The checked seventh-coordinate arrays represent the classical
    division fraction over the full polynomial ring, not just mod Ψ₁₃. -/
namespace Cryptopals.SchoofPsi13RawSevenFractionMeaning

open Cryptopals.SchoofPsi7PublishedBase
open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi2)
open Cryptopals.SchoofPsi13ClassicalData
open Cryptopals.SchoofPsi13RawSevenFractionData
open Cryptopals.SchoofPsi13RawSevenQData (cubicSq psi3Psi4 base)
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem phi7_represents_classical : denote phi7 = W.Φ (7 : ℤ) := by
  have h0 := congrArg denote
    Cryptopals.SchoofPsi13RawSevenFractionStep0.checked
  have h1 := congrArg denote
    Cryptopals.SchoofPsi13RawSevenFractionStep1.checked
  have h2 := congrArg denote
    Cryptopals.SchoofPsi13RawSevenFractionStep2.checked
  have h3 := congrArg denote
    Cryptopals.SchoofPsi13RawSevenFractionStep3.checked
  rw [denote_mul, psi6,
    Cryptopals.SchoofPsi11Classical.published_psi6_represents_classical,
    Cryptopals.SchoofPsi13ClassicalFinal.published_psi8_represents_classical]
    at h0
  rw [denote_mul, ← h0,
    Cryptopals.SchoofPsi7PublishedBase.psi2_represents] at h1
  rw [denote_mul,
    Cryptopals.SchoofPsi13ClassicalFinal.psi7_square_represents] at h2
  have xRepresents : denote [0, 1] = (X : Polynomial (ZMod field)) := by
    simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  rw [xRepresents] at h2
  have difference := Cryptopals.SchoofIntBridge.sourceIntegerDifference_correct
    field xPsi7Sq psi6Psi8Psi2
  change denote (sourceIntegerDifference field xPsi7Sq psi6Psi8Psi2) =
    denote xPsi7Sq - denote psi6Psi8Psi2 at difference
  rw [Cryptopals.SchoofPsi13RawSevenFractionStep3.checked] at difference
  rw [← h2, ← h1] at difference
  calc
    denote phi7 = X * W.preΨ (7 : ℤ) ^ 2 -
        W.preΨ (6 : ℤ) * W.preΨ (8 : ℤ) * W.Ψ₂Sq := difference
    _ = W.Φ (7 : ℤ) := by
      simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
        show ¬ Even (7 : ℤ) by decide, ↓reduceIte,
        Int.reduceAdd, Int.reduceSub, _root_.mul_one]
      ring

theorem seventh_z_polynomial :
    denote Cryptopals.SchoofPsi13ScalarData.seven.z.constant =
      W.preΨ (7 : ℤ) * denote q := by
  rw [← Cryptopals.SchoofPsi13RawSevenFractionFinal.seventh_z_factor,
    denote_mul, psi7,
    Cryptopals.SchoofPsi7Published.published_psi7_represents_classical]

theorem seventh_x_polynomial :
    denote Cryptopals.SchoofPsi13ScalarData.seven.x.constant =
      W.Φ (7 : ℤ) * denote q ^ 2 := by
  have square := congrArg denote
    Cryptopals.SchoofPsi13RawSevenFractionStep4.checked
  rw [denote_mul] at square
  rw [← Cryptopals.SchoofPsi13RawSevenFractionFinal.seventh_x_factor,
    denote_mul, phi7_represents_classical, ← square]
  ring

theorem q_polynomial :
    denote q = C (16 : ZMod field) * W.Ψ₃ * W.preΨ₄ *
      denote Cryptopals.SchoofPsi13FastPair.cubic ^ 2 := by
  have h0 := congrArg denote Cryptopals.SchoofPsi13RawSevenQStep0.checked
  have h1 := congrArg denote Cryptopals.SchoofPsi13RawSevenQStep1.checked
  have h2 := congrArg denote Cryptopals.SchoofPsi13RawSevenQStep2.checked
  have h3 := congrArg denote Cryptopals.SchoofPsi13RawSevenQStep3.checked
  rw [denote_mul] at h0 h1 h2 h3
  have sixteen : denote [16] = C (16 : ZMod field) := by
    simp [denote, Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]
  rw [sixteen] at h3
  rw [← h0, ← h1] at h2
  rw [← h2] at h3
  rw [Cryptopals.SchoofPsi7PublishedBase.psi3_represents,
    Cryptopals.SchoofPsi7PublishedBase.psi4_represents] at h3
  calc
    denote q = C (16 : ZMod field) *
        (W.Ψ₃ * W.preΨ₄ *
          (denote Cryptopals.SchoofPsi13FastPair.cubic *
            denote Cryptopals.SchoofPsi13FastPair.cubic)) := h3.symm
    _ = _ := by ring

theorem q_nonzero_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (curve : y * y =
      (denote Cryptopals.SchoofPsi13FastPair.cubic).eval₂ hom x)
    (psi3Nonzero : (W.Ψ₃).eval₂ hom x ≠ 0)
    (psi4Nonzero : (W.preΨ₄).eval₂ hom x ≠ 0)
    (yNonzero : y ≠ 0) :
    (denote q).eval₂ hom x ≠ 0 := by
  have sixteenBase : (16 : ZMod field) ≠ 0 := by decide
  have sixteenNonzero : hom (16 : ZMod field) ≠ 0 := by
    simpa using (RingHom.injective hom).ne sixteenBase
  have h := congrArg (fun f : Polynomial (ZMod field) => f.eval₂ hom x)
    q_polynomial
  simp only [Polynomial.eval₂_mul, Polynomial.eval₂_pow] at h
  have sixteenEvaluated :
      (16 : Polynomial (ZMod field)).eval₂ hom x ≠ 0 := by
    simpa only [Polynomial.eval₂_ofNat, map_ofNat] using sixteenNonzero
  rw [← curve] at h
  rw [h]
  exact mul_ne_zero
    (mul_ne_zero
      (mul_ne_zero sixteenEvaluated psi3Nonzero) psi4Nonzero)
    (pow_ne_zero 2 (mul_ne_zero yNonzero yNonzero))

private theorem constant_pair_denotation
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) (value : List Int) :
    Cryptopals.SchoofPsi13JacobianMeaning.denotePair hom x y
      ⟨value, []⟩ = (denote value).eval₂ hom x := by
  simp [Cryptopals.SchoofPsi13JacobianMeaning.denotePair,
    Cryptopals.SchoofIntegerCertificate.integerPairAt, denote,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty]

theorem seventh_z_at_curve
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K) :
    (Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi13ScalarData.seven).z =
      (W.preΨ (7 : ℤ)).eval₂ hom x * (denote q).eval₂ hom x := by
  have h := congrArg (fun f : Polynomial (ZMod field) => f.eval₂ hom x)
    seventh_z_polynomial
  simp only [Polynomial.eval₂_mul] at h
  change Cryptopals.SchoofPsi13JacobianMeaning.denotePair hom x y
    Cryptopals.SchoofPsi13ScalarData.seven.z = _
  rw [show Cryptopals.SchoofPsi13ScalarData.seven.z =
      ⟨Cryptopals.SchoofPsi13ScalarData.seven.z.constant, []⟩ by rfl,
    constant_pair_denotation]
  exact h

theorem seventh_fraction_of_finite
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (finite : (Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi13ScalarData.seven).z ≠ 0) :
    let point := Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi13ScalarData.seven
    point.x / point.z ^ 2 =
      (W.Φ (7 : ℤ)).eval₂ hom x / (W.ΨSq (7 : ℤ)).eval₂ hom x := by
  let point := Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y
    Cryptopals.SchoofPsi13ScalarData.seven
  let factor := (denote q).eval₂ hom x
  let psi := (W.preΨ (7 : ℤ)).eval₂ hom x
  let phi := (W.Φ (7 : ℤ)).eval₂ hom x
  have xValue : point.x = phi * factor ^ 2 := by
    have h := congrArg (fun f : Polynomial (ZMod field) => f.eval₂ hom x)
      seventh_x_polynomial
    simp only [Polynomial.eval₂_mul, Polynomial.eval₂_pow] at h
    change Cryptopals.SchoofPsi13JacobianMeaning.denotePair hom x y
      Cryptopals.SchoofPsi13ScalarData.seven.x = _
    rw [show Cryptopals.SchoofPsi13ScalarData.seven.x =
        ⟨Cryptopals.SchoofPsi13ScalarData.seven.x.constant, []⟩ by rfl,
      constant_pair_denotation]
    exact h
  have zValue : point.z = psi * factor := by
    have h := congrArg (fun f : Polynomial (ZMod field) => f.eval₂ hom x)
      seventh_z_polynomial
    simp only [Polynomial.eval₂_mul] at h
    change Cryptopals.SchoofPsi13JacobianMeaning.denotePair hom x y
      Cryptopals.SchoofPsi13ScalarData.seven.z = _
    rw [show Cryptopals.SchoofPsi13ScalarData.seven.z =
        ⟨Cryptopals.SchoofPsi13ScalarData.seven.z.constant, []⟩ by rfl,
      constant_pair_denotation]
    exact h
  have factorNonzero : factor ≠ 0 := by
    intro zero
    exact finite (by rw [zValue, zero, mul_zero])
  have psiNonzero : psi ≠ 0 := by
    intro zero
    exact finite (by rw [zValue, zero, zero_mul])
  have denominator : (W.ΨSq (7 : ℤ)).eval₂ hom x = psi ^ 2 := by
    simp [WeierstrassCurve.ΨSq, show ¬ Even (7 : ℤ) by decide,
      Polynomial.eval₂_pow, psi]
  dsimp only
  rw [xValue, zValue, denominator]
  field_simp
  ring

end Cryptopals.SchoofPsi13RawSevenFractionMeaning
