import SchoofPsi19ClassicalFinal
import SchoofPsi19PowerArithmetic

/-! Connect the literal quotient arithmetic to the classical division polynomial. -/
namespace Cryptopals.SchoofPsi19PowerCompute

set_option maxRecDepth 8192

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem source_represents_classical :
    fromCoefficients (castCoefficients field (initial ++ [19])) =
      W.preΨ (19 : ℤ) := by
  have coefficients : initial ++ [19] =
      Cryptopals.SchoofPsi19ClassicalData.psi19 := by decide
  rw [coefficients]
  exact Cryptopals.SchoofPsi19ClassicalFinal.published_psi19_represents_classical

theorem normalized_root_of_classical
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (root : ((W.preΨ (19 : ℤ)).map hom).eval x = 0) :
    (fromCoefficients (castCoefficients field
      (normalizeIntegerCoefficients field (initial ++ [19]) inverseLead))).eval₂
        hom x = 0 := by
  have source :
      (fromCoefficients (castCoefficients field (initial ++ [19]))).eval₂
        hom x = 0 := by
    rw [source_represents_classical]
    simpa only [Polynomial.eval₂_eq_eval_map] using root
  rw [normalized_polynomial_is_scaled, Polynomial.eval₂_mul, source,
    zero_mul]

theorem mulMod_at_classical_root
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (left right : List ℤ)
    (root : ((W.preΨ (19 : ℤ)).map hom).eval x = 0) :
    denote hom x (mulMod left right) =
      denote hom x left * denote hom x right := by
  unfold denote mulMod
  rw [Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce_at_root
    field hom initial _ 19 inverseLead x inverse_lead_mod_field
    (normalized_root_of_classical hom x root)]
  rw [Cryptopals.SchoofIntBridge.multiplyIntegerLoops_correct,
    Polynomial.eval₂_mul]

theorem denote_x
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E) :
    denote hom x [0, 1] = x := by
  simp [denote, castCoefficients, fromCoefficients_cons,
    fromCoefficients_empty]

end Cryptopals.SchoofPsi19PowerCompute
