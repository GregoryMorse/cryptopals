import SEAGuardedKernelPolynomial59
import Mathlib.RingTheory.Polynomial.Resultant.Basic
import Mathlib.Algebra.Polynomial.Bivariate

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! Eliminate the eta variable from a cleared kernel with a fixed-size
Sylvester determinant. Fixed sizes make specialization valid when a
numerator loses degree. Its geometric value is the product over the whole
eta fiber, with multiplicities; no eta-root distinctness is assumed. -/
namespace Cryptopals.SEAKernelResultant59

open Polynomial

variable {R S : Type*} [CommRing R] [CommRing S]

noncomputable local instance polynomialSemiring (A : Type*) [CommRing A] : Semiring (Polynomial A) :=
  (Polynomial.commRing (R := A)).toSemiring

theorem swap_map (f : R →+* S) (P : R[X][X]) :
    (Bivariate.swap P).map (Polynomial.mapRingHom f) =
      Bivariate.swap (P.map (Polynomial.mapRingHom f)) := by
  have commute : (Polynomial.mapRingHom f).comp (Polynomial.C : R →+* R[X]) =
      (Polynomial.C : S →+* S[X]).comp f := by
    ext r
    simp only [RingHom.comp_apply,Polynomial.coe_mapRingHom,Polynomial.map_C]
  induction P using Polynomial.induction_on' with
  | add p q hp hq => simp only [map_add,hp,hq,Polynomial.map_add]
  | monomial n p =>
    simp only [Bivariate.swap_monomial,Polynomial.map_monomial,Polynomial.map_mul,
      Polynomial.map_map,Polynomial.map_C,Polynomial.coe_mapRingHom,Polynomial.map_pow,Polynomial.map_X]
    rw [commute]

noncomputable def norm (m n : Nat) (fiber : R[X]) (P : R[X][X]) : R[X] :=
  Polynomial.resultant (fiber.map (Polynomial.C : R →+* R[X])) (Bivariate.swap P) m n

theorem norm_map (f : R →+* S) (m n : Nat) (fiber : R[X]) (P : R[X][X]) :
    (norm m n fiber P).map f =
      norm m n (fiber.map f) (P.map (Polynomial.mapRingHom f)) := by
  have commute : (Polynomial.mapRingHom f).comp (Polynomial.C : R →+* R[X]) =
      (Polynomial.C : S →+* S[X]).comp f := by
    ext r
    simp only [RingHom.comp_apply,Polynomial.coe_mapRingHom,Polynomial.map_C]
  unfold norm
  change (Polynomial.mapRingHom f) _ = _
  rw [← Polynomial.resultant_map_map,Polynomial.map_map,commute,swap_map,Polynomial.map_map]

theorem eval_swap (t : R) (P : R[X][X]) :
    (Bivariate.swap P).eval (Polynomial.C t) = P.map (Polynomial.evalRingHom t) := by
  induction P using Polynomial.induction_on' with
  | add p q hp hq => simp only [map_add,Polynomial.eval_add,Polynomial.map_add,hp,hq]
  | monomial n p =>
    have coeff : (p.map (Polynomial.C : R →+* R[X])).eval (Polynomial.C t) =
        Polynomial.C (p.eval t) := by
      induction p using Polynomial.induction_on' with
      | add a b ha hb => simp only [Polynomial.map_add,Polynomial.eval_add,map_add,ha,hb]
      | monomial k a =>
        simp only [Polynomial.map_monomial,Polynomial.eval_monomial,map_mul,map_pow]
    rw [Bivariate.swap_monomial,Polynomial.eval_mul,coeff,Polynomial.eval_C,Polynomial.map_monomial]
    exact Polynomial.C_mul_X_pow_eq_monomial

theorem norm_specializes_to_product {F I : Type*} [CommRing F] [IsDomain F] [Fintype I]
    (f : R →+* F) (fiber : R[X]) (P : R[X][X]) (n : Nat)
    (bound : (Bivariate.swap P).natDegree ≤ n) (eta : I → F)
    (factorization : fiber.map f = ∏ i : I, (Polynomial.X-Polynomial.C (eta i))) :
    (norm (Fintype.card I) n fiber P).map f =
      ∏ i : I, P.map (Polynomial.eval₂RingHom f (eta i)) := by
  classical
  let Q := P.map (Polynomial.mapRingHom f)
  have bound' : (Bivariate.swap Q).natDegree ≤ n := by
    rw [← swap_map]
    exact Polynomial.natDegree_map_le.trans bound
  have degree : (∏ i : I, ((Polynomial.X-Polynomial.C (Polynomial.C (eta i))) : F[X][X])).natDegree =
      Fintype.card I := by simp
  have result := Polynomial.resultant_prod_left Finset.univ
    (fun i : I => (Polynomial.X-Polynomial.C (Polynomial.C (eta i)) : F[X][X]))
    (Bivariate.swap Q) n (by simp) bound'
  rw [degree] at result
  simp only [Polynomial.natDegree_X_sub_C,Polynomial.resultant_X_sub_C_left _ _ _ bound',eval_swap] at result
  rw [norm_map,norm,factorization,Polynomial.map_prod]
  have lifted (t : F) : (Polynomial.X-Polynomial.C t).map (Polynomial.C : F →+* F[X]) =
      (Polynomial.X-Polynomial.C (Polynomial.C t) : F[X][X]) := by
    have h := map_sub (Polynomial.mapRingHom (Polynomial.C : F →+* F[X])) Polynomial.X (Polynomial.C t)
    simpa only [Polynomial.coe_mapRingHom,Polynomial.map_X,Polynomial.map_C] using h
  trans (∏ i : I, (Polynomial.X-Polynomial.C (Polynomial.C (eta i)) : F[X][X])).resultant
    (Bivariate.swap Q) (Fintype.card I) n
  · congr 1
    apply Finset.prod_congr rfl
    intro i _
    exact lifted (eta i)
  rw [result]
  apply Finset.prod_congr rfl
  intro i _
  simp only [Q,Polynomial.map_map]
  congr 1
  ext r <;> simp [RingHom.comp_apply,Polynomial.coe_mapRingHom,Polynomial.coe_evalRingHom]

theorem scalar_resultant_specializes_to_product {F I : Type*} [CommRing F] [IsDomain F] [Fintype I]
    (f : R →+* F) (fiber P : R[X]) (n : Nat) (bound : P.natDegree ≤ n) (eta : I → F)
    (factorization : fiber.map f = ∏ i : I, (Polynomial.X-Polynomial.C (eta i))) :
    f (Polynomial.resultant fiber P (Fintype.card I) n) = ∏ i : I, P.eval₂ f (eta i) := by
  classical
  have mappedBound : (P.map f).natDegree ≤ n := Polynomial.natDegree_map_le.trans bound
  have degree : (∏ i : I, (Polynomial.X-Polynomial.C (eta i))).natDegree = Fintype.card I := by simp
  have result := Polynomial.resultant_prod_left Finset.univ
    (fun i : I => (Polynomial.X-Polynomial.C (eta i))) (P.map f) n (by simp) mappedBound
  rw [degree] at result
  simp only [Polynomial.natDegree_X_sub_C,Polynomial.resultant_X_sub_C_left _ _ _ mappedBound] at result
  rw [← Polynomial.resultant_map_map,factorization]
  simpa only [Polynomial.eval₂_eq_eval_map] using result

end Cryptopals.SEAKernelResultant59
