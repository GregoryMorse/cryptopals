import SchoofPsi11FastProof
import SchoofPsi11ClassicalFinal

/-! The fast quotient modulus is exactly the normalized classical Ψ₁₁
    polynomial on the published curve, so every classical root satisfies
    the fast reducer's root hypothesis. -/
namespace Cryptopals.SchoofPsi11RootBridge

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge

abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem source_represents_classical :
    fromCoefficients (castCoefficients field
      (Cryptopals.SchoofPsi11PowerCompute.initial ++ [11])) =
      W.preΨ (11 : ℤ) := by
  have coefficients :
      Cryptopals.SchoofPsi11PowerCompute.initial ++ [11] =
        Cryptopals.SchoofPsi11PublishedData.coefficients := by decide
  rw [coefficients]
  exact Cryptopals.SchoofPsi11ClassicalFinal.published_psi11_represents_classical

theorem fast_root_of_classical
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (11 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi11FastProof.polynomial.eval₂ hom x = 0 := by
  have source :
      (fromCoefficients (castCoefficients field
        (Cryptopals.SchoofPsi11PowerCompute.initial ++ [11]))).eval₂ hom x = 0 := by
    rw [source_represents_classical]
    simpa only [Polynomial.eval₂_eq_eval_map] using root
  change (fromCoefficients (castCoefficients field
    Cryptopals.SchoofPsi11FastModulus.modulus)).eval₂ hom x = 0
  rw [Cryptopals.SchoofPsi11FastProof.modulus_matches_published,
    normalized_polynomial_is_scaled, Polynomial.eval₂_mul, source, zero_mul]

end Cryptopals.SchoofPsi11RootBridge
