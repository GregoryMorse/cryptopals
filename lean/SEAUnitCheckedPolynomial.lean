import SEAUnitCheckedExpression59
import SEAEtaRationalPolynomial59

set_option autoImplicit false
set_option Elab.async false

/-! Checked evaluation commutes with finite polynomial evaluation in an
arbitrary commutative quotient ring. No field or squarefree hypothesis
is needed. In particular sparse partials introduce no new inverse guards. -/
namespace Cryptopals.SEAUnitCheckedPolynomial

open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAEtaRationalPolynomial59 SEAUnitCheckedExpression59

variable {A R Q : Type*} [CommRing A] [CommRing R] [CommRing Q]

theorem checked_add (f : R→+*Q) (a b : Expr R) (x y : Q)
    (ha : checkedValue f a=some x) (hb : checkedValue f b=some y) :
    checkedValue f (a+b)=some (x+y) := by
  change checkedValue f (.add a b)=_
  simp only [checkedValue,ha,hb]

theorem checked_mul (f : R→+*Q) (a b : Expr R) (x y : Q)
    (ha : checkedValue f a=some x) (hb : checkedValue f b=some y) :
    checkedValue f (a*b)=some (x*y) := by
  change checkedValue f (.mul a b)=_
  simp only [checkedValue,ha,hb]

theorem checked_neg (f : R→+*Q) (a : Expr R) (x : Q) (ha : checkedValue f a=some x) :
    checkedValue f (-a)=some (-x) := by
  change checkedValue f (.neg a)=_
  simp only [checkedValue,ha]

theorem checked_sub (f : R→+*Q) (a b : Expr R) (x y : Q)
    (ha : checkedValue f a=some x) (hb : checkedValue f b=some y) :
    checkedValue f (a-b)=some (x-y) := by
  rw [sub_eq_add_neg]
  exact checked_add f a (-b) x (-y) ha (checked_neg f b y hb)

theorem checked_div (f : R→+*Q) (a b : Expr R) (x y inverse : Q)
    (ha : checkedValue f a=some x) (hb : checkedValue f b=some y) (certificate : y*inverse=1) :
    checkedValue f (a/b)=some (x*inverse) := by
  have checked := (checked_inverse_iff_product y inverse).mpr certificate
  change checkedValue f (.mul a (.inv b))=_
  simp only [checkedValue,ha,hb,checked]

theorem checked_power (f : R→+*Q) (a : Expr R) (x : Q)
    (ha : checkedValue f a=some x) (exponent : Nat) :
    checkedValue f (power a exponent)=some (x^exponent) := by
  induction exponent with
  | zero => change some (f ((1 : Nat) : R))=some (x^0); simp
  | succ exponent ih =>
      rw [power,pow_succ]
      exact checked_mul f _ a _ x ih ha

theorem checked_sum_map {I : Type*} (f : R→+*Q) (indices : List I) (term : I→Expr R) (result : I→Q)
    (valid : ∀ i∈indices,checkedValue f (term i)=some (result i)) :
    checkedValue f (listSum (indices.map term))=some ((indices.map result).sum) := by
  induction indices with
  | nil => change some (f ((0 : Nat) : R))=some 0; simp
  | cons i rest ih =>
      simp only [List.map_cons,listSum,List.sum_cons]
      exact checked_add f _ _ _ _ (valid i List.mem_cons_self)
        (ih (fun j member => valid j (List.mem_cons_of_mem i member)))

theorem checked_polynomial (coefficients : A→+*R) (f : R→+*Q) (polynomial : MvPolynomial (Fin 2) A)
    (a b : Expr R) (x y : Q) (ha : checkedValue f a=some x) (hb : checkedValue f b=some y) :
    checkedValue f (polynomialAt coefficients polynomial a b)=
      some (MvPolynomial.eval₂ (f.comp coefficients) (fun i => if i=0 then x else y) polynomial) := by
  classical
  unfold polynomialAt
  have checked := checked_sum_map f polynomial.support.toList
    (fun m => Expression.atom (coefficients (polynomial.coeff m))*power a (m 0)*power b (m 1))
    (fun m => f (coefficients (polynomial.coeff m))*x^(m 0)*y^(m 1)) (by
      intro m _
      exact checked_mul f _ _ _ _
        (checked_mul f _ _ _ _ rfl (checked_power f a x ha _)) (checked_power f b y hb _))
  rw [checked]
  congr 1
  rw [Finset.sum_map_toList,MvPolynomial.eval₂_eq']
  apply Finset.sum_congr rfl
  intro m _
  simp only [Fin.prod_univ_two,ite_true,one_ne_zero,ite_false,RingHom.comp_apply]
  ring

theorem checked_partial (coefficients : A→+*R) (f : R→+*Q) (polynomial : MvPolynomial (Fin 2) A)
    (a b : Expr R) (x y : Q) (ha : checkedValue f a=some x) (hb : checkedValue f b=some y) (dx dy : Nat) :
    checkedValue f (partialAt coefficients polynomial a b dx dy)=
      some (MvPolynomial.eval₂ (f.comp coefficients) (fun i => if i=0 then x else y)
        ((MvPolynomial.pderiv 0)^[dx] ((MvPolynomial.pderiv 1)^[dy] polynomial))) :=
  checked_polynomial coefficients f _ a b x y ha hb

end Cryptopals.SEAUnitCheckedPolynomial
