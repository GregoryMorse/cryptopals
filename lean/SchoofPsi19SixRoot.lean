import SchoofPsi19SixCoprime
import SchoofPsi11Classical

/-! The Bézout certificate excludes Ψ₆ from every geometric Ψ₁₉ root. -/
namespace Cryptopals.SchoofPsi19SixRoot

open Cryptopals.SchoofPsi19SixData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem coefficients_represents :
    denote coefficients = W.preΨ (19 : ℤ) := by
  rw [coefficients_eq_classical,
    Cryptopals.SchoofPsi19ClassicalFinal.published_psi19_represents_classical]

theorem lowerFactor_represents :
    denote lowerFactor = W.preΨ (6 : ℤ) := by
  rw [lowerFactor_eq_classical_source,
    Cryptopals.SchoofPsi11Classical.published_psi6_represents_classical]

theorem six_nonzero_at_root
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x : K)
    (root : (W.preΨ (19 : ℤ)).eval₂ hom x = 0) :
    (W.preΨ (6 : ℤ)).eval₂ hom x ≠ 0 := by
  have coefficientZero : (denote coefficients).eval₂ hom x = 0 := by
    rw [coefficients_represents]
    exact root
  have bezout := congrArg (fun f : Polynomial (ZMod field) =>
      f.eval₂ hom x)
    Cryptopals.SchoofPsi19SixCoprime.polynomial_bezout
  have lowerNonzero : (denote lowerFactor).eval₂ hom x ≠ 0 := by
    intro zero
    simp only [Cryptopals.SchoofPsi19SixData.bezoutSum,
      Polynomial.eval₂_add, Polynomial.eval₂_mul,
      Polynomial.eval₂_one] at bezout
    change (fromCoefficients
      (castCoefficients field coefficients)).eval₂ hom x = 0
      at coefficientZero
    change (fromCoefficients
      (castCoefficients field lowerFactor)).eval₂ hom x = 0 at zero
    rw [coefficientZero, zero] at bezout
    simp at bezout
  rw [lowerFactor_represents] at lowerNonzero
  exact lowerNonzero

end Cryptopals.SchoofPsi19SixRoot
