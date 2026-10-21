import SchoofPsi19LowerCoprime
import SchoofPsi19LowerProduct
import SchoofPsi19Exceptional

/-! At a classical Ψ₁₉ root, the ninth and tenth division polynomials,
and therefore both x-coordinate denominators, are nonzero. -/
namespace Cryptopals.SchoofPsi19LowerRoot

open Cryptopals.SchoofPsi19LowerData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem lower_product_represents :
    denote lowerProduct = W.preΨ (9 : ℤ) * W.preΨ (10 : ℤ) := by
  have h := Cryptopals.SchoofPsi19LowerProduct.checked
  rw [Cryptopals.SchoofPsi17ClassicalFinal.psi9_represents,
    Cryptopals.SchoofPsi17ClassicalFinal.psi10_represents] at h
  exact h

theorem coefficients_represents :
    denote coefficients = W.preΨ (19 : ℤ) := by
  rw [Cryptopals.SchoofPsi19LowerData.coefficients_eq_classical,
    Cryptopals.SchoofPsi19ClassicalFinal.published_psi19_represents_classical]

theorem lower_factors_nonzero_at_root
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x : K)
    (root : (W.preΨ (19 : ℤ)).eval₂ hom x = 0) :
    (W.preΨ (9 : ℤ)).eval₂ hom x ≠ 0 ∧
      (W.preΨ (10 : ℤ)).eval₂ hom x ≠ 0 := by
  have coefficientZero : (denote coefficients).eval₂ hom x = 0 := by
    rw [coefficients_represents]
    exact root
  change (fromCoefficients (castCoefficients field coefficients)).eval₂ hom x = 0
    at coefficientZero
  have bezout := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x) Cryptopals.SchoofPsi19LowerCoprime.polynomial_bezout
  have lowerNonzero : (denote lowerProduct).eval₂ hom x ≠ 0 := by
    intro zero
    change (fromCoefficients (castCoefficients field lowerProduct)).eval₂ hom x = 0
      at zero
    simp only [Cryptopals.SchoofPsi19LowerData.bezoutSum,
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
    (root : (W.preΨ (19 : ℤ)).eval₂
      (algebraMap (ZMod field) K) x = 0) :
    let a : K := ((-95051 : ℤ) : K)
    let b : K := ((11279326 : ℤ) : K)
    ((shortCurve a b).ΨSq (9 : ℤ)).eval x ≠ 0 ∧
      ((shortCurve a b).ΨSq (10 : ℤ)).eval x ≠ 0 := by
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
  have map9 : (W.preΨ (9 : ℤ)).map hom = WK.preΨ (9 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have map10 : (W.preΨ (10 : ℤ)).map hom = WK.preΨ (10 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have map19 : (W.preΨ (19 : ℤ)).map hom = WK.preΨ (19 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  obtain ⟨base9, base10⟩ := lower_factors_nonzero_at_root hom x root
  have nineNonzero : (WK.preΨ (9 : ℤ)).eval x ≠ 0 := by
    simpa only [← Polynomial.eval_map, map9] using base9
  have tenNonzero : (WK.preΨ (10 : ℤ)).eval x ≠ 0 := by
    simpa only [← Polynomial.eval_map, map10] using base10
  have classicalRoot : (WK.preΨ (19 : ℤ)).eval x = 0 := by
    change (W.preΨ (19 : ℤ)).eval₂ hom x = 0 at root
    rw [← Polynomial.eval_map, map19] at root
    exact root
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne twoBase
    simpa only [map_ofNat, map_zero] using mapped
  have yNonzero :=
    Cryptopals.SchoofPsi19Exceptional.psi19_root_nonvertical
      a b x y onCurve classicalRoot
  have psi2Nonzero :=
    Cryptopals.SchoofPsi7Exceptional.psi2_nonzero_of_nonvertical
      a b x y onCurve twoNonzero yNonzero
  constructor
  · simpa only [WK, WeierstrassCurve.ΨSq,
      show ¬ Even (9 : ℤ) by decide, ↓reduceIte,
      Polynomial.eval_mul, Polynomial.eval_pow,
      _root_.mul_one] using pow_ne_zero 2 nineNonzero
  · simpa only [WK, WeierstrassCurve.ΨSq,
      show Even (10 : ℤ) by decide, ↓reduceIte,
      Polynomial.eval_mul, Polynomial.eval_pow] using
      mul_ne_zero (pow_ne_zero 2 tenNonzero) psi2Nonzero

theorem fractions_agree_at_classical_root
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Nonsingular x y)
    (root : (W.preΨ (19 : ℤ)).eval₂
      (algebraMap (ZMod field) K) x = 0) :
    let a : K := ((-95051 : ℤ) : K)
    let b : K := ((11279326 : ℤ) : K)
    ((shortCurve a b).Φ (9 : ℤ)).eval x /
      ((shortCurve a b).ΨSq (9 : ℤ)).eval x =
    ((shortCurve a b).Φ (10 : ℤ)).eval x /
      ((shortCurve a b).ΨSq (10 : ℤ)).eval x := by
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
  have rootK : ((shortCurve a b).preΨ (19 : ℤ)).eval x = 0 := by
    have map19 : (W.preΨ (19 : ℤ)).map hom =
        (shortCurve a b).preΨ (19 : ℤ) := by
      rw [← WeierstrassCurve.map_preΨ, curveMap]
    change (W.preΨ (19 : ℤ)).eval₂ hom x = 0 at root
    rw [← Polynomial.eval_map, map19] at root
    exact root
  obtain ⟨nine, ten⟩ :=
    denominators_nonzero_at_classical_root x y onCurve root
  exact (Cryptopals.SchoofPsi19Initial.classical_psi19_root_iff_nine_ten_x
    a b x nine ten).mp rootK

end Cryptopals.SchoofPsi19LowerRoot
