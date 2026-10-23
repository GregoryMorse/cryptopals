import SEAKernelResultant59
import SEAEtaNewton
import Mathlib.FieldTheory.KummerExtension

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! The ordinary eta conjugates are a cyclic norm. Their complete product
is an integral resultant over the coefficient ring, not a collection of
sampled Newton quotients. The ring can itself be PowerSeries Int. -/
namespace Cryptopals.SEACyclotomicNorm59

open Polynomial SEAKernelResultant59

variable {R : Type*} [CommRing R]

noncomputable def cyclicElement (ell : Nat) (cells : Fin ell → R) : R[X] :=
  ∑ r : Fin ell, monomial r.val (cells r)

noncomputable def cyclicNorm (ell : Nat) (cells : Fin ell → R) : R[X] :=
  let P : R[X][X] := X-C (cyclicElement ell cells)
  norm ell (Bivariate.swap P).natDegree (X^ell-1) P

theorem cyclic_element_evaluation {E : Type*} [CommRing E]
    (ell : Nat) (cells : Fin ell → R) (f : R →+* E) (zeta : E) :
    (cyclicElement ell cells).eval₂ f zeta = ∑ r : Fin ell, f (cells r)*zeta^r.val := by
  simp only [cyclicElement,Polynomial.eval₂_finsetSum,Polynomial.eval₂_monomial]

theorem cyclic_norm_product {E : Type*} [CommRing E] [IsDomain E]
    (ell : Nat) (positive : 0<ell) (cells : Fin ell → R) (f : R →+* E)
    (zeta : E) (primitive : IsPrimitiveRoot zeta ell) :
    (cyclicNorm ell cells).map f = ∏ i : Fin ell,
      (X-C (∑ r : Fin ell, f (cells r)*(zeta^i.val)^r.val)) := by
  classical
  let P : R[X][X] := X-C (cyclicElement ell cells)
  have factor : (X^ell-1 : R[X]).map f = ∏ i : Fin ell, (X-C (zeta^i.val)) := by
    calc
      _ = ∏ i ∈ Finset.range ell, (X-C (zeta^i)) := by
        simpa only [Polynomial.map_sub,Polynomial.map_pow,Polynomial.map_X,
          Polynomial.map_one,Polynomial.C_1,mul_one] using
            (X_pow_sub_C_eq_prod primitive positive (one_pow ell))
      _ = _ := Finset.prod_range _
  have product := norm_specializes_to_product f (X^ell-1) P (Bivariate.swap P).natDegree
    le_rfl (fun i : Fin ell => zeta^i.val) factor
  rw [Fintype.card_fin] at product
  change (norm ell (Bivariate.swap P).natDegree (X^ell-1) P).map f = _
  rw [product]
  apply Finset.prod_congr rfl
  intro i _
  simp only [P,Polynomial.map_sub,Polynomial.map_X,Polynomial.map_C,
    Polynomial.coe_eval₂RingHom,cyclic_element_evaluation]

theorem cyclic_norm_coefficient {E : Type*} [CommRing E] [IsDomain E]
    (ell : Nat) (positive : 0<ell) (cells : Fin ell → R) (f : R →+* E)
    (zeta : E) (primitive : IsPrimitiveRoot zeta ell) (i : Nat) (within : i≤ell) :
    f ((cyclicNorm ell cells).coeff (ell-i)) =
      SEAEtaNewton.normCoeff (fun j : Fin ell => ∑ r : Fin ell, f (cells r)*(zeta^j.val)^r.val) i := by
  rw [← Polynomial.coeff_map,cyclic_norm_product ell positive cells f zeta primitive]
  simpa only [Fintype.card_fin] using SEAEtaNewton.norm_coefficient_of_product
    (fun j : Fin ell => ∑ r : Fin ell, f (cells r)*(zeta^j.val)^r.val) i (by simpa using within)

end Cryptopals.SEACyclotomicNorm59
