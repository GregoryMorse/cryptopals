import SEAEtaConditionalTransfer59
import Mathlib.Algebra.Polynomial.FieldDivision

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! Clear all coefficient denominators of a monic kernel simultaneously.
The complete source guard product multiplies numerator and denominator:
at rejected inputs both become zero. This permits polynomial product/norm
identities without assuming that every analytic input is accepted. -/
namespace Cryptopals.SEAGuardedKernelPolynomial59

open Polynomial SEAEtaRationalExpression59 SEAEtaConditionalTransfer59

variable {R F : Type*} [CommRing R] [Field F]

noncomputable def monicPolynomial (n : Nat) (coeff : Fin n → R) : R[X] :=
  X^n + ∑ i : Fin n, monomial i.val (coeff i)

noncomputable def commonDenominator (n : Nat) (coeff : Fin n → Expression R) : R :=
  ∏ i : Fin n, (fraction (coeff i)).2

noncomputable def otherDenominators (n : Nat) (coeff : Fin n → Expression R) (i : Fin n) : R :=
  ∏ j ∈ Finset.univ.erase i, (fraction (coeff j)).2

noncomputable def clearedPolynomial (n : Nat) (coeff : Fin n → Expression R) : R[X] :=
  C (commonDenominator n coeff)*X^n +
    ∑ i : Fin n, monomial i.val ((fraction (coeff i)).1 * otherDenominators n coeff i)

noncomputable def guardedDenominator (n : Nat) (coeff : Fin n → Expression R)
    (witness : Expression R) : R := guardProduct witness * commonDenominator n coeff

noncomputable def guardedPolynomial (n : Nat) (coeff : Fin n → Expression R)
    (witness : Expression R) : R[X] := C (guardProduct witness) * clearedPolynomial n coeff

private theorem denominator_decomposition (n : Nat) (coeff : Fin n → Expression R) (i : Fin n) :
    (fraction (coeff i)).2 * otherDenominators n coeff i = commonDenominator n coeff := by
  classical
  exact Finset.mul_prod_erase _ (fun j : Fin n => (fraction (coeff j)).2) (Finset.mem_univ i)

theorem cleared_polynomial_map (f : R →+* F) (n : Nat) (coeff : Fin n → Expression R)
    (good : ∀ i, Good f (coeff i)) :
    (clearedPolynomial n coeff).map f = C (f (commonDenominator n coeff)) *
      monicPolynomial n (fun i => value f (coeff i)) := by
  classical
  simp only [clearedPolynomial,monicPolynomial,Polynomial.map_add,Polynomial.map_mul,
    Polynomial.map_pow,Polynomial.map_C,Polynomial.map_X,Polynomial.map_sum,Polynomial.map_monomial]
  rw [mul_add,Finset.mul_sum]
  congr 1
  apply Finset.sum_congr rfl
  intro i _
  rw [Polynomial.C_mul_monomial]
  congr 1
  rw [value_eq_fraction f (coeff i) (good i),map_mul,
    ← denominator_decomposition n coeff i,map_mul]
  field_simp [denominator_nonzero f (coeff i) (good i)]

theorem guarded_polynomial_map (f : R →+* F) (n : Nat) (coeff : Fin n → Expression R)
    (witness : Expression R) (covered : Good f witness → ∀ i, Good f (coeff i)) :
    (guardedPolynomial n coeff witness).map f = C (f (guardedDenominator n coeff witness)) *
      monicPolynomial n (fun i => value f (coeff i)) := by
  classical
  by_cases good : Good f witness
  · rw [guardedPolynomial,Polynomial.map_mul,Polynomial.map_C,
      cleared_polynomial_map f n coeff (covered good),← mul_assoc,← Polynomial.C_mul]
    simp only [guardedDenominator,map_mul]
  · have zero : f (guardProduct witness)=0 := by
      by_contra nonzero
      exact good ((guard_product_nonzero_iff f witness).mp nonzero)
    simp only [guardedPolynomial,guardedDenominator,Polynomial.map_mul,Polynomial.map_C,
      map_mul,zero,Polynomial.C_0,zero_mul]

theorem guarded_denominator_nonzero_iff (f : R →+* F) (n : Nat) (coeff : Fin n → Expression R)
    (witness : Expression R) (covered : Good f witness → ∀ i, Good f (coeff i)) :
    f (guardedDenominator n coeff witness) ≠ 0 ↔ Good f witness := by
  classical
  rw [guardedDenominator,map_mul,mul_ne_zero_iff,guard_product_nonzero_iff]
  constructor
  · exact And.left
  · intro good
    refine ⟨good,?_⟩
    simp only [commonDenominator,map_prod,Finset.prod_ne_zero_iff]
    intro i _
    exact denominator_nonzero f (coeff i) (covered good i)

theorem guarded_product_map {I : Type*} [Fintype I]
    (maps : I → (R →+* F)) (n : Nat) (coeff : Fin n → Expression R) (witness : Expression R)
    (covered : ∀ index, Good (maps index) witness → ∀ i, Good (maps index) (coeff i)) :
    (∏ index : I, (guardedPolynomial n coeff witness).map (maps index)) =
      C (∏ index : I, maps index (guardedDenominator n coeff witness)) *
        ∏ index : I, monicPolynomial n (fun i => value (maps index) (coeff i)) := by
  classical
  simp only [guarded_polynomial_map _ n coeff witness (covered _),Finset.prod_mul_distrib,
    map_prod]

theorem monic_polynomial_of_coefficients (K : F[X]) (n : Nat)
    (monic : K.Monic) (degree : K.natDegree=n) :
    monicPolynomial n (fun i => K.coeff i.val)=K := by
  classical
  have expansion := K.as_sum_range_C_mul_X_pow' (show K.natDegree < n+1 by omega)
  rw [Finset.sum_range_succ,show K.coeff n=1 by rw [← degree]; exact monic.coeff_natDegree,
    Polynomial.C_1,one_mul] at expansion
  unfold monicPolynomial
  rw [Fin.sum_univ_eq_sum_range (fun i => Polynomial.monomial i (K.coeff i)) n]
  simpa only [Polynomial.C_mul_X_pow_eq_monomial,add_comm] using expansion.symm

end Cryptopals.SEAGuardedKernelPolynomial59
