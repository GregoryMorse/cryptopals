import SchoofPsi13FastProof
import SchoofPsi13ClassicalFinal

/-! Every classical thirteenth-division root satisfies the independently
    checked monic fast quotient relation. -/
namespace Cryptopals.SchoofPsi13RootBridge

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge

abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem source_represents_classical :
    fromCoefficients (castCoefficients field
      (Cryptopals.SchoofPsi13PowerCompute.initial ++ [13])) =
      W.preΨ (13 : ℤ) := by
  have coefficients :
      Cryptopals.SchoofPsi13PowerCompute.initial ++ [13] =
        Cryptopals.SchoofPsi13PublishedData.coefficients := by decide
  rw [coefficients]
  exact Cryptopals.SchoofPsi13ClassicalFinal.published_psi13_represents_classical

theorem fast_root_of_classical
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (13 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0 := by
  have source :
      (fromCoefficients (castCoefficients field
        (Cryptopals.SchoofPsi13PowerCompute.initial ++ [13]))).eval₂ hom x = 0 := by
    rw [source_represents_classical]
    simpa only [Polynomial.eval₂_eq_eval_map] using root
  change (fromCoefficients (castCoefficients field
    Cryptopals.SchoofPsi13FastModulus.modulus)).eval₂ hom x = 0
  rw [Cryptopals.SchoofPsi13FastProof.modulus_matches_published,
    normalized_polynomial_is_scaled, Polynomial.eval₂_mul, source, zero_mul]

end Cryptopals.SchoofPsi13RootBridge
