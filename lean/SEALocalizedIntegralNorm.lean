import SEAStoredNorm

set_option autoImplicit false
set_option Elab.async false

/-! The exact integer coefficient norm is the localized research norm.
Characteristic-zero polynomial identity and injective localization
embedding establish the identity once; subsequent prime/quotient maps
are genuine ring maps. Finite-field point samples are not used. -/
namespace Cryptopals.SEALocalizedIntegralNorm

open Polynomial SEAEtaLocalizedNorm59

theorem complex_realization (ell verification : Nat) [NeZero ell] [Fact (Nat.Prime ell)] :
    SEAStoredNorm.norm (Int.castRingHom Complex) ell verification=
      (localizedNorm ell verification).map (Polynomial.mapRingHom (complexEmbedding ell)) := by
  apply Polynomial.ext
  intro index
  apply Polynomial.funext
  intro j
  have integerFiber := SEAStoredNorm.field_norm_fiber (F:=Complex) ell verification
    (fun index positive _ => Nat.cast_ne_zero.mpr (by omega)) j
  have composition : (Polynomial.evalRingHom j).comp (Polynomial.mapRingHom (complexEmbedding ell))=
      Polynomial.eval₂RingHom (complexEmbedding ell) j := by
    apply RingHom.ext
    intro polynomial
    simp only [RingHom.comp_apply,Polynomial.coe_evalRingHom,Polynomial.coe_mapRingHom,
      Polynomial.coe_eval₂RingHom,Polynomial.eval_map]
  have localizedFiber : ((localizedNorm ell verification).map (Polynomial.mapRingHom (complexEmbedding ell))).map
      (Polynomial.evalRingHom j)=SEAEtaUniversalNewton59.fiber ell verification j := by
    rw [Polynomial.map_map,composition]
    exact norm_specialization ell verification (inverse ell) (complexEmbedding ell) j (mapped_inverse_constraint ell _)
  have coefficient := congrArg (fun polynomial : Polynomial Complex => polynomial.coeff index)
    (integerFiber.trans localizedFiber.symm)
  simpa only [Polynomial.coeff_map,Polynomial.coe_evalRingHom] using coefficient

theorem integral_norm (ell verification : Nat) [NeZero ell] [Fact (Nat.Prime ell)] :
    SEAStoredNorm.norm (Int.castRingHom (Coefficients ell)) ell verification=localizedNorm ell verification := by
  apply Polynomial.map_injective (Polynomial.mapRingHom (complexEmbedding ell))
    (Polynomial.map_injective (complexEmbedding ell) (complex_embedding_injective ell))
  rw [SEAStoredNorm.norm_map]
  have composition : (complexEmbedding ell).comp (Int.castRingHom (Coefficients ell))=Int.castRingHom Complex := by
    ext n
    simp
  rw [composition,complex_realization]

theorem mapped_integral_norm {R : Type*} [CommRing R] (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (hom : Coefficients ell→+*R) :
    SEAStoredNorm.norm (Int.castRingHom R) ell verification=
      (localizedNorm ell verification).map (Polynomial.mapRingHom hom) := by
  rw [←integral_norm,SEAStoredNorm.norm_map]
  have composition : hom.comp (Int.castRingHom (Coefficients ell))=Int.castRingHom R := by
    ext n
    simp
  rw [composition]

theorem row_map {R S : Type*} [CommRing R] [CommRing S] (hom : R→+*S) (row : Polynomial R) :
    MvPolynomial.map hom (Polynomial.eval₂ (MvPolynomial.C : R→+*MvPolynomial (Fin 2) R) (MvPolynomial.X 1) row)=
      Polynomial.eval₂ (MvPolynomial.C : S→+*MvPolynomial (Fin 2) S) (MvPolynomial.X 1) (row.map hom) := by
  induction row using Polynomial.induction_on' with
  | add left right hl hr => simp only [Polynomial.eval₂_add,map_add,Polynomial.map_add,hl,hr]
  | monomial index coefficient =>
      simp only [Polynomial.eval₂_monomial,Polynomial.map_monomial,map_mul,map_pow,MvPolynomial.map_C,MvPolynomial.map_X]

theorem bivariate_map {R S : Type*} [CommRing R] [CommRing S] (hom : R→+*S) (polynomial : Polynomial (Polynomial R)) :
    MvPolynomial.map hom (SEAEtaBivariateNorm59.asBivariate polynomial)=
      SEAEtaBivariateNorm59.asBivariate (polynomial.map (Polynomial.mapRingHom hom)) := by
  induction polynomial using Polynomial.induction_on' with
  | add left right hl hr => simp only [map_add,Polynomial.map_add,hl,hr]
  | monomial index coefficient =>
      simp only [SEAEtaBivariateNorm59.asBivariate,Polynomial.coe_eval₂RingHom,Polynomial.eval₂_monomial,
        Polynomial.map_monomial,Polynomial.coe_mapRingHom,map_mul,map_pow,MvPolynomial.map_X]
      rw [row_map]

theorem actual_polynomial {R : Type*} [CommRing R] (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (hom : Coefficients ell→+*R) (rows : List (List Int))
    (spec : SEAEtaNormalizedCore.Spec (Int.castRingHom R) ell verification rows) :
    SEAElkiesPartialSemantics.polynomial (Int.castRingHom R) (SEAElkiesPartialLayout.cells 0 rows)=
      MvPolynomial.map hom (SEAEtaBivariateNorm59.asBivariate (localizedNorm ell verification)) := by
  rw [SEAStoredNorm.actual_bivariate_norm _ ell verification rows spec,mapped_integral_norm _ _ hom]
  exact (bivariate_map hom (localizedNorm ell verification)).symm

end Cryptopals.SEALocalizedIntegralNorm
