import SchoofPsi17LowerCoprime
import SchoofPsi17LowerProduct
import SchoofPsi17Exceptional

/-! The published Ψ₁₇ root cannot be a root of Ψ₈ or Ψ₉. -/
namespace Cryptopals.SchoofPsi17LowerRoot

open Cryptopals.SchoofPsi17LowerData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem lower_product_represents :
    denote lowerProduct = W.preΨ (8 : ℤ) * W.preΨ (9 : ℤ) := by
  have h := congrArg denote Cryptopals.SchoofPsi17LowerProduct.checked
  rw [Cryptopals.SchoofPsi7PublishedBase.denote_mul,
    Cryptopals.SchoofPsi13ClassicalFinal.published_psi8_represents_classical,
    Cryptopals.SchoofPsi17ClassicalFinal.psi9_represents] at h
  exact h

theorem coefficients_represents :
    denote coefficients = W.preΨ (17 : ℤ) := by
  rw [Cryptopals.SchoofPsi17LowerData.coefficients_eq_classical,
    Cryptopals.SchoofPsi17ClassicalFinal.published_psi17_represents_classical]

theorem lower_factors_nonzero_at_root
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x : K)
    (root : (W.preΨ (17 : ℤ)).eval₂ hom x = 0) :
    (W.preΨ (8 : ℤ)).eval₂ hom x ≠ 0 ∧
      (W.preΨ (9 : ℤ)).eval₂ hom x ≠ 0 := by
  have coefficientZero : (denote coefficients).eval₂ hom x = 0 := by
    rw [coefficients_represents]
    exact root
  change (fromCoefficients (castCoefficients field coefficients)).eval₂ hom x = 0
    at coefficientZero
  have bezout := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x) Cryptopals.SchoofPsi17LowerCoprime.polynomial_bezout
  have lowerNonzero : (denote lowerProduct).eval₂ hom x ≠ 0 := by
    intro zero
    change (fromCoefficients (castCoefficients field lowerProduct)).eval₂ hom x = 0
      at zero
    simp only [Cryptopals.SchoofPsi17LowerData.bezoutSum,
      Polynomial.eval₂_add, Polynomial.eval₂_mul,
      Polynomial.eval₂_one] at bezout
    rw [coefficientZero, zero] at bezout
    simp at bezout
  rw [lower_product_represents, Polynomial.eval₂_mul] at lowerNonzero
  exact mul_ne_zero_iff.mp lowerNonzero

theorem denominators_nonzero_at_classical_root
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Nonsingular x y)
    (root : (W.preΨ (17 : ℤ)).eval₂
      (algebraMap (ZMod field) K) x = 0) :
    let a : K := ((-95051 : ℤ) : K)
    let b : K := ((11279326 : ℤ) : K)
    ((shortCurve a b).ΨSq (8 : ℤ)).eval x ≠ 0 ∧
      ((shortCurve a b).ΨSq (9 : ℤ)).eval x ≠ 0 := by
  let hom := algebraMap (ZMod field) K
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  let WK := shortCurve a b
  have ha : hom (-95051 : ZMod field) = a := by
    change hom ((-95051 : ℤ) : ZMod field) = ((-95051 : ℤ) : K)
    exact map_intCast hom (-95051 : ℤ)
  have hb : hom (11279326 : ZMod field) = b := by
    change hom ((11279326 : ℤ) : ZMod field) = ((11279326 : ℤ) : K)
    exact map_intCast hom (11279326 : ℤ)
  have curveMap : W.map hom = WK := by
    ext <;> simp [W, WK, shortCurve, ha, hb]
  have map8 : (W.preΨ (8 : ℤ)).map hom = WK.preΨ (8 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have map9 : (W.preΨ (9 : ℤ)).map hom = WK.preΨ (9 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have map17 : (W.preΨ (17 : ℤ)).map hom = WK.preΨ (17 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  obtain ⟨base8, base9⟩ := lower_factors_nonzero_at_root hom x root
  have eightNonzero : (WK.preΨ (8 : ℤ)).eval x ≠ 0 := by
    simpa only [← Polynomial.eval_map, map8] using base8
  have nineNonzero : (WK.preΨ (9 : ℤ)).eval x ≠ 0 := by
    simpa only [← Polynomial.eval_map, map9] using base9
  have classicalRoot : (WK.preΨ (17 : ℤ)).eval x = 0 := by
    change (W.preΨ (17 : ℤ)).eval₂ hom x = 0 at root
    rw [← Polynomial.eval_map, map17] at root
    exact root
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne twoBase
    simpa only [map_ofNat, map_zero] using mapped
  have yNonzero :=
    Cryptopals.SchoofPsi17Exceptional.psi17_root_nonvertical
      a b x y onCurve classicalRoot
  have psi2Nonzero :=
    Cryptopals.SchoofPsi7Exceptional.psi2_nonzero_of_nonvertical
      a b x y onCurve twoNonzero yNonzero
  constructor
  · simpa only [WK, WeierstrassCurve.ΨSq,
      show Even (8 : ℤ) by decide, ↓reduceIte,
      Polynomial.eval_mul, Polynomial.eval_pow] using
      mul_ne_zero (pow_ne_zero 2 eightNonzero) psi2Nonzero
  · simpa only [WK, WeierstrassCurve.ΨSq,
      show ¬ Even (9 : ℤ) by decide, ↓reduceIte,
      Polynomial.eval_mul, Polynomial.eval_pow,
      _root_.mul_one] using pow_ne_zero 2 nineNonzero

theorem fractions_agree_at_classical_root
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Nonsingular x y)
    (root : (W.preΨ (17 : ℤ)).eval₂
      (algebraMap (ZMod field) K) x = 0) :
    let a : K := ((-95051 : ℤ) : K)
    let b : K := ((11279326 : ℤ) : K)
    ((shortCurve a b).Φ (8 : ℤ)).eval x /
      ((shortCurve a b).ΨSq (8 : ℤ)).eval x =
    ((shortCurve a b).Φ (9 : ℤ)).eval x /
      ((shortCurve a b).ΨSq (9 : ℤ)).eval x := by
  let hom := algebraMap (ZMod field) K
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  have curveMap : W.map hom = shortCurve a b := by
    have ha : hom (-95051 : ZMod field) = a := by
      change hom ((-95051 : ℤ) : ZMod field) = ((-95051 : ℤ) : K)
      exact map_intCast hom (-95051 : ℤ)
    have hb : hom (11279326 : ZMod field) = b := by
      change hom ((11279326 : ℤ) : ZMod field) = ((11279326 : ℤ) : K)
      exact map_intCast hom (11279326 : ℤ)
    ext <;> simp [W, shortCurve, ha, hb]
  have rootK : ((shortCurve a b).preΨ (17 : ℤ)).eval x = 0 := by
    have map17 : (W.preΨ (17 : ℤ)).map hom =
        (shortCurve a b).preΨ (17 : ℤ) := by
      rw [← WeierstrassCurve.map_preΨ, curveMap]
    change (W.preΨ (17 : ℤ)).eval₂ hom x = 0 at root
    rw [← Polynomial.eval_map, map17] at root
    exact root
  obtain ⟨eight, nine⟩ :=
    denominators_nonzero_at_classical_root x y onCurve root
  exact (Cryptopals.SchoofPsi17Initial.classical_psi17_root_iff_eight_nine_x
    a b x eight nine).mp rootK

end Cryptopals.SchoofPsi17LowerRoot
