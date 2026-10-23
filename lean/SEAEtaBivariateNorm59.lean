import SEAEtaLocalizedNorm59
import Mathlib.Algebra.MvPolynomial.Funext

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Identify the localized nested polynomial norm with the bivariate
relation used by the actual source partial-derivative formulas. Thus
their existing complex identities apply to this same algebraic norm. -/
namespace Cryptopals.SEAEtaBivariateNorm59

open Polynomial MvPolynomial SEAEtaLocalizedNorm59

noncomputable def asBivariate {R : Type*} [CommRing R] :
    Polynomial (Polynomial R) →+* MvPolynomial (Fin 2) R :=
  Polynomial.eval₂RingHom
    (Polynomial.eval₂RingHom MvPolynomial.C (MvPolynomial.X 1)) (MvPolynomial.X 0)

theorem as_bivariate_value {R S : Type*} [CommRing R] [CommRing S]
    (f : R →+* S) (p : Polynomial (Polynomial R)) (x y : S) :
    MvPolynomial.eval₂Hom f (fun i => if i=0 then x else y) (asBivariate p) =
      p.eval₂ (Polynomial.eval₂RingHom f y) x := by
  induction p using Polynomial.induction_on' with
  | add p q hp hq => simp only [map_add, Polynomial.eval₂_add, hp, hq]
  | monomial n a =>
    simp only [asBivariate, Polynomial.coe_eval₂RingHom, Polynomial.eval₂_monomial,
      map_mul, map_pow, MvPolynomial.eval₂Hom_X', ite_true]
    congr 1
    induction a using Polynomial.induction_on' with
    | add p q hp hq => simp only [Polynomial.eval₂_add, map_add, hp, hq]
    | monomial n a => simp [Polynomial.eval₂_monomial]

theorem complex_localized_relation (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell]
    (primitive : IsPrimitiveRoot zeta ell) :
    MvPolynomial.map (complexEmbedding ell) (asBivariate (localizedNorm ell terms)) =
      SEAEtaGeneratedRelation59.relation zeta ell terms := by
  apply MvPolynomial.funext
  intro values
  have twoValues : (fun i : Fin 2 => if i=0 then values 0 else values 1) = values := by
    funext i
    fin_cases i <;> simp
  rw [← twoValues]
  rw [← MvPolynomial.eval₂_eq_eval_map]
  change MvPolynomial.eval₂Hom (complexEmbedding ell) (fun i => if i=0 then values 0 else values 1)
      (asBivariate (localizedNorm ell terms)) = _
  rw [as_bivariate_value]
  have normValue : (localizedNorm ell terms).eval₂
      (Polynomial.eval₂RingHom (complexEmbedding ell) (values 1)) (values 0) =
      Polynomial.eval (values 0) (SEAEtaUniversalNewton59.fiber ell terms (values 1)) := by
    rw [← Polynomial.eval_map, localizedNorm,
      norm_specialization ell terms (inverse ell) (complexEmbedding ell) (values 1)
        (mapped_inverse_constraint ell _)]
  rw [normValue]
  change _ = SEAEtaPartialCalculus59.value
    (SEAEtaGeneratedRelation59.relation zeta ell terms) (values 0) (values 1)
  rw [SEAEtaGeneratedRelation59.generated_relation_value]
  unfold SEAEtaUniversalNewton59.fiber
  apply congrArg (Polynomial.eval (values 0))
  unfold SEAEtaNewton.assemble
  apply Finset.sum_congr rfl
  intro i member
  congr 1
  apply SEAEtaAnalyticNorm.recover_congr_prefix _ _ (ell+1)
  · intro k stage
    exact SEAEtaUniversalNewton59.complex_trace_value zeta ell terms k primitive stage (values 1)
  · exact Nat.sub_le _ _

theorem prime_field_bivariate_value
    (p ell terms : ℕ) [Fact (Nat.Prime p)] (large : ell+1 < p) (x y : ZMod p) :
    MvPolynomial.eval₂Hom (primeSpecialization p ell large) (fun i => if i=0 then x else y)
        (asBivariate (localizedNorm ell terms)) =
      Polynomial.eval x (SEAEtaUniversalNewton59.fiber ell terms y) := by
  rw [as_bivariate_value, ← Polynomial.eval_map, prime_localized_norm p ell terms large y]

end Cryptopals.SEAEtaBivariateNorm59
