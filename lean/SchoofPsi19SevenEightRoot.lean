import SchoofPsi19SevenEightCoprime
import SchoofPsi19SevenEightProduct

/-! A Ψ₁₉ root does not annihilate the seventh or eighth division
polynomial. These are the finite-projective factors for the 8P + P path. -/
namespace Cryptopals.SchoofPsi19SevenEightRoot

open Cryptopals.SchoofPsi19SevenEightData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem lower_product_represents :
    denote lowerProduct = W.preΨ (7 : ℤ) * W.preΨ (8 : ℤ) := by
  have h := Cryptopals.SchoofPsi19SevenEightProduct.checked
  rw [Cryptopals.SchoofPsi7Published.published_psi7_represents_classical,
    Cryptopals.SchoofPsi13ClassicalFinal.published_psi8_represents_classical] at h
  exact h

theorem coefficients_represents :
    denote coefficients = W.preΨ (19 : ℤ) := by
  rw [Cryptopals.SchoofPsi19SevenEightData.coefficients_eq_classical,
    Cryptopals.SchoofPsi19ClassicalFinal.published_psi19_represents_classical]

theorem seventh_eighth_nonzero_at_root
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x : K)
    (root : (W.preΨ (19 : ℤ)).eval₂ hom x = 0) :
    (W.preΨ (7 : ℤ)).eval₂ hom x ≠ 0 ∧
      (W.preΨ (8 : ℤ)).eval₂ hom x ≠ 0 := by
  have coefficientZero : (denote coefficients).eval₂ hom x = 0 := by
    rw [coefficients_represents]
    exact root
  change (fromCoefficients (castCoefficients field coefficients)).eval₂ hom x = 0
    at coefficientZero
  have bezout := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x) Cryptopals.SchoofPsi19SevenEightCoprime.polynomial_bezout
  have lowerNonzero : (denote lowerProduct).eval₂ hom x ≠ 0 := by
    intro zero
    change (fromCoefficients (castCoefficients field lowerProduct)).eval₂ hom x = 0
      at zero
    simp only [Cryptopals.SchoofPsi19SevenEightData.bezoutSum,
      Polynomial.eval₂_add, Polynomial.eval₂_mul,
      Polynomial.eval₂_one] at bezout
    rw [coefficientZero, zero] at bezout
    simp at bezout
  rw [lower_product_represents, Polynomial.eval₂_mul] at lowerNonzero
  exact mul_ne_zero_iff.mp lowerNonzero

theorem fourth_nonzero_at_root
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x : K)
    (root : (W.preΨ (19 : ℤ)).eval₂ hom x = 0) :
    W.preΨ₄.eval₂ hom x ≠ 0 := by
  have eightNonzero := (seventh_eighth_nonzero_at_root hom x root).2
  have recurrence := shortCurve_prePsi_even_host
    (-95051 : ZMod field) (11279326 : ZMod field) 4
  have factor : W.preΨ (8 : ℤ) = W.preΨ₄ *
      (W.Ψ₃ ^ 2 * W.preΨ (6 : ℤ) -
        W.preΨ (5 : ℤ) ^ 2) := by
    simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
      WeierstrassCurve.preΨ_two, WeierstrassCurve.preΨ_three,
      WeierstrassCurve.preΨ_four, _root_.one_mul] using recurrence
  have h := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x) factor
  simp only [Polynomial.eval₂_mul] at h
  intro zero
  apply eightNonzero
  rw [h, zero, zero_mul]

end Cryptopals.SchoofPsi19SevenEightRoot
