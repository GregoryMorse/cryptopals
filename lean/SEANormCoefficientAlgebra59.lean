import SEAEtaNewton

set_option autoImplicit false

/-! Functoriality, reindexing and homogeneous scaling of the actual signed
elementary-symmetric coefficients used by Newton recovery. -/
namespace Cryptopals.SEANormCoefficientAlgebra59

open Polynomial SEAEtaNewton

theorem norm_coefficient_map {I R S : Type*} [Fintype I] [CommRing R] [CommRing S]
    (f : R →+* S) (roots : I → R) (n : Nat) (within : n≤Fintype.card I) :
    f (normCoeff roots n)=normCoeff (fun i => f (roots i)) n := by
  classical
  rw [← norm_coefficient_of_product roots n within,← Polynomial.coeff_map]
  simp only [Polynomial.map_prod,Polynomial.map_sub,Polynomial.map_X,Polynomial.map_C]
  exact norm_coefficient_of_product _ n within

theorem norm_coefficient_equiv {I J R : Type*} [Fintype I] [Fintype J] [CommRing R]
    (e : I ≃ J) (roots : J → R) (n : Nat) (within : n≤Fintype.card J) :
    normCoeff (fun i => roots (e i)) n=normCoeff roots n := by
  classical
  have card := Fintype.card_congr e
  rw [← norm_coefficient_of_product roots n within,
    ← norm_coefficient_of_product (fun i => roots (e i)) n (by omega),card]
  exact congrArg (fun P : R[X] => P.coeff (Fintype.card J-n))
    (e.prod_comp (fun j => X-C (roots j)))

theorem norm_coefficient_scale {I R : Type*} [Fintype I] [CommRing R]
    (roots : I → R) (scalar : R) (n : Nat) :
    normCoeff (fun i => scalar*roots i) n=scalar^n*normCoeff roots n := by
  classical
  simp only [normCoeff,MvPolynomial.aeval_esymm_eq_multiset_esymm]
  have same : Finset.univ.val.map (fun i => scalar*roots i) =
      (Finset.univ.val.map roots).map (fun r => scalar*r) := by
    simp only [Multiset.map_map,Function.comp_def]
  rw [same]
  have scaled := Multiset.pow_smul_esymm scalar n (Finset.univ.val.map roots)
  simp only [smul_eq_mul] at scaled
  rw [← scaled]
  ring

end Cryptopals.SEANormCoefficientAlgebra59
