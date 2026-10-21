import SchoofPsi17ClassicalFinal
import SchoofIntegerCertificate
import PrattField

/-! Source-shaped polynomial quotient arithmetic for the published Ψ₁₇.
The integer-array reduction is used only through its proved root law. -/
namespace Cryptopals.SchoofPsi17PowerCompute

set_option maxRecDepth 8192

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge

abbrev field : ℕ := 233970423115425145524320034830162017933
abbrev inverseLead : ℤ := 68814830328066219271858833773577064098

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using Cryptopals.PrattField.published_field_prime_literal⟩

def initial : List ℤ :=
  Cryptopals.SchoofPsi17ClassicalData.psi17.dropLast

def mulMod (left right : List ℤ) : List ℤ :=
  Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce
    field initial 17 inverseLead
    (Cryptopals.SchoofIntBridge.multiplyIntegerLoops field left right)

noncomputable def denote
    {E : Type*} [Field E] (hom : ZMod field →+* E)
    (x : E) (value : List ℤ) : E :=
  (fromCoefficients (castCoefficients field value)).eval₂ hom x

theorem inverse_lead_mod_field :
    (17 : ZMod field) * (inverseLead : ZMod field) = 1 := by decide

theorem source_represents_classical :
    fromCoefficients (castCoefficients field (initial ++ [17])) =
      W.preΨ (17 : ℤ) := by
  have coefficients : initial ++ [17] =
      Cryptopals.SchoofPsi17ClassicalData.psi17 := by decide
  rw [coefficients]
  exact Cryptopals.SchoofPsi17ClassicalFinal.published_psi17_represents_classical

theorem normalized_root_of_classical
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (root : ((W.preΨ (17 : ℤ)).map hom).eval x = 0) :
    (fromCoefficients (castCoefficients field
      (normalizeIntegerCoefficients field (initial ++ [17]) inverseLead))).eval₂
        hom x = 0 := by
  have source :
      (fromCoefficients (castCoefficients field (initial ++ [17]))).eval₂
        hom x = 0 := by
    rw [source_represents_classical]
    simpa only [Polynomial.eval₂_eq_eval_map] using root
  rw [normalized_polynomial_is_scaled, Polynomial.eval₂_mul, source,
    zero_mul]

theorem mulMod_at_classical_root
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E)
    (left right : List ℤ)
    (root : ((W.preΨ (17 : ℤ)).map hom).eval x = 0) :
    denote hom x (mulMod left right) =
      denote hom x left * denote hom x right := by
  unfold denote mulMod
  rw [Cryptopals.SchoofIntegerCertificate.pythonTorsionReduce_at_root
    field hom initial _ 17 inverseLead x inverse_lead_mod_field
    (normalized_root_of_classical hom x root)]
  rw [Cryptopals.SchoofIntBridge.multiplyIntegerLoops_correct,
    Polynomial.eval₂_mul]

theorem denote_x
    {E : Type*} [Field E] (hom : ZMod field →+* E) (x : E) :
    denote hom x [0, 1] = x := by
  simp [denote, castCoefficients, fromCoefficients_cons,
    fromCoefficients_empty]

end Cryptopals.SchoofPsi17PowerCompute
