import SEAEtaGeneratedRows59
import SEAEtaBivariateNorm59

set_option autoImplicit false
set_option maxHeartbeats 2000000

/-! The generated relation agrees as a polynomial, before specializing j.
Equality as finite-field functions would not justify native derivatives.
Here integral coefficient equality descends through the faithful complex
embedding, then maps to every admissible characteristic. -/
namespace Cryptopals.SEAEtaGeneratedPolynomial59

open Polynomial SEAEtaGeneratedRows59 SEAEtaIntegerPolynomial59
open SEAEtaIntegerExtraction59 SEAEtaPolynomialSeries SEAEtaHostFiberBridge
open SEAEtaRelationSpecialization SEAEtaLocalizedNorm59 SEAEtaBivariateNorm59

noncomputable def integerRelation (ell terms : Nat) [NeZero ell] : Int[X][X] :=
  ∑ i ∈ Finset.range (ell+2), monomial (ell+1-i) (rowPolynomial ell terms i)

theorem integer_relation_specialization {F : Type*} [Field F]
    (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell)
    (denominators : ∀ k : Nat, 0 < k → k ≤ ell+1 → (k:F)≠0) (j : F) :
    (integerRelation ell terms).map (Polynomial.eval₂RingHom (Int.castRingHom F) j)=
      SEAEtaUniversalNewton59.fiber ell terms j := by
  rw [← serialized_integer_fiber zeta ell terms primitive denominators j]
  simp only [integerRelation,Polynomial.map_sum,Polynomial.map_monomial,
    Polynomial.coe_eval₂RingHom,assembledFiber]
  apply Finset.sum_congr rfl
  intro i _
  congr 1
  rw [Polynomial.eval₂_eq_eval_map]
  have degree := (Polynomial.natDegree_map_le (p := rowPolynomial ell terms i)
    (f := Int.castRingHom F)).trans (row_polynomial_degree ell terms i)
  rw [Polynomial.eval_eq_sum_range' (Nat.lt_succ_of_le degree) j]
  apply Finset.sum_congr rfl
  intro n _
  rw [Polynomial.coeff_map]
  rfl

private theorem nested_map_commutes {R S T : Type*} [CommRing R] [CommRing S] [CommRing T]
    (f : R →+* S) (g : S →+* T) :
    (Polynomial.mapRingHom g).comp (Polynomial.mapRingHom f)=
      Polynomial.mapRingHom (g.comp f) := by
  apply RingHom.ext
  intro p
  simp only [RingHom.comp_apply,Polynomial.coe_mapRingHom,Polynomial.map_map]

theorem integer_relation_localized (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)] :
    (integerRelation ell terms).map (Polynomial.mapRingHom (Int.castRingHom (Coefficients ell)))=
      localizedNorm ell terms := by
  let z := Complex.exp (2*Real.pi*Complex.I/(ell:Complex))
  let zeta : Complexˣ := Units.mk0 z (Complex.exp_ne_zero _)
  have primitive : IsPrimitiveRoot zeta ell := IsPrimitiveRoot.coe_units_iff.mp
    (Complex.isPrimitiveRoot_exp ell (NeZero.ne ell))
  have denominators (k : Nat) (positive : 0 < k) (_ : k ≤ ell+1) : (k:Complex)≠0 :=
    Nat.cast_ne_zero.mpr (by omega)
  apply Polynomial.map_injective (Polynomial.mapRingHom (complexEmbedding ell))
    (Polynomial.map_injective _ (complex_embedding_injective ell))
  rw [Polynomial.map_map,nested_map_commutes]
  have scalar : (complexEmbedding ell).comp (Int.castRingHom (Coefficients ell))=
      Int.castRingHom Complex := Subsingleton.elim _ _
  rw [scalar]
  apply Polynomial.ext
  intro i
  apply Polynomial.funext
  intro j
  have left := integer_relation_specialization zeta ell terms primitive denominators j
  have right := norm_specialization ell terms (inverse ell) (complexEmbedding ell) j
    (mapped_inverse_constraint ell _)
  have cells := congrArg (fun P : Complex[X] => P.coeff i) (left.trans right.symm)
  simp only [Polynomial.coeff_map,Polynomial.coe_eval₂RingHom] at cells ⊢
  simp only [Polynomial.coe_mapRingHom,← Polynomial.eval₂_eq_eval_map]
  exact cells

theorem integer_relation_prime_map (p ell terms : Nat) [Fact (Nat.Prime p)]
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : ell+1 < p) :
    (integerRelation ell terms).map (Polynomial.mapRingHom (Int.castRingHom (ZMod p)))=
      (localizedNorm ell terms).map (Polynomial.mapRingHom (primeSpecialization p ell admissible)) := by
  rw [← integer_relation_localized ell terms,Polynomial.map_map,nested_map_commutes]
  congr 2
  exact Subsingleton.elim _ _

theorem as_bivariate_map {R S : Type*} [CommRing R] [CommRing S]
    (f : R →+* S) (P : R[X][X]) :
    MvPolynomial.map f (asBivariate P)=asBivariate (P.map (Polynomial.mapRingHom f)) := by
  induction P using Polynomial.induction_on' with
  | add p q hp hq => simp only [map_add,Polynomial.map_add,hp,hq]
  | monomial n p =>
    simp only [asBivariate,Polynomial.coe_eval₂RingHom,Polynomial.eval₂_monomial,
      Polynomial.map_monomial,map_mul,map_pow,MvPolynomial.map_X]
    congr 1
    induction p using Polynomial.induction_on' with
    | add p q hp hq => simp only [Polynomial.eval₂_add,map_add,hp,hq]
    | monomial m c =>
      simp only [Polynomial.coe_mapRingHom,Polynomial.map_monomial,Polynomial.eval₂_monomial,map_mul,map_pow,
        MvPolynomial.map_C,MvPolynomial.map_X]

theorem integer_bivariate_prime_map (p ell terms : Nat) [Fact (Nat.Prime p)]
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : ell+1 < p) :
    asBivariate ((integerRelation ell terms).map (Polynomial.mapRingHom (Int.castRingHom (ZMod p))))=
      asBivariate ((localizedNorm ell terms).map (Polynomial.mapRingHom (primeSpecialization p ell admissible))) := by
  rw [integer_relation_prime_map p ell terms admissible]

theorem generated_modular_partials (p ell terms dx dy : Nat) [Fact (Nat.Prime p)]
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : ell+1 < p) :
    (MvPolynomial.pderiv 0)^[dx] ((MvPolynomial.pderiv 1)^[dy]
      (MvPolynomial.map (Int.castRingHom (ZMod p)) (asBivariate (integerRelation ell terms))))=
    (MvPolynomial.pderiv 0)^[dx] ((MvPolynomial.pderiv 1)^[dy]
      (MvPolynomial.map (primeSpecialization p ell admissible) (asBivariate (localizedNorm ell terms)))) := by
  rw [as_bivariate_map,as_bivariate_map,integer_relation_prime_map p ell terms admissible]

end Cryptopals.SEAEtaGeneratedPolynomial59
