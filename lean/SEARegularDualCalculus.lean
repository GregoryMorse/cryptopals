import SEARegularJetInstance
import SEAEtaRationalPolynomial59

set_option autoImplicit false
set_option maxHeartbeats 1500000

/-! Finite dual-number evaluation connects the actual tangent arithmetic
to the existing rational-expression derivative calculus. Polynomial
substitution proves the two-variable chain rule in every characteristic. -/
namespace Cryptopals.SEARegularDualCalculus

open MvPolynomial SEAEtaRationalExpression59
open scoped RightActions

variable {A R F : Type*} [CommRing A] [CommRing R] [Field F]

theorem partials_commute (P : MvPolynomial (Fin 2) R) (i j : Fin 2) :
    pderiv i (pderiv j P)=pderiv j (pderiv i P) := by
  induction P using MvPolynomial.induction_on with
  | C a => simp
  | add P Q hp hq => simp [hp,hq]
  | mul_X P n hp =>
      simp only [pderiv_mul,map_add,pderiv_X,Pi.single_apply]
      split_ifs <;> simp_all

theorem mixed_order (P : MvPolynomial (Fin 2) R) (dx dy : Nat) :
    SEAElkiesPartialSemantics.mixed dx dy P=(pderiv 0)^[dx] ((pderiv 1)^[dy] P) := by
  have commute : Function.Commute (pderiv (R := R) (0 : Fin 2)) (pderiv (R := R) (1 : Fin 2)) :=
    fun Q => partials_commute Q 0 1
  exact ((commute.iterate_iterate dx dy) P).symm

theorem map_iterate {S : Type*} [CommRing S] (f : R →+* S) (P : MvPolynomial (Fin 2) R)
    (i : Fin 2) (n : Nat) : (pderiv i)^[n] (MvPolynomial.map f P)=MvPolynomial.map f ((pderiv i)^[n] P) := by
  induction n with
  | zero => rfl
  | succ n ih => rw [Function.iterate_succ_apply',Function.iterate_succ_apply',ih,pderiv_map]

theorem map_mixed {S : Type*} [CommRing S] (f : R →+* S) (P : MvPolynomial (Fin 2) R) (dx dy : Nat) :
    SEAElkiesPartialSemantics.mixed dx dy (MvPolynomial.map f P)=MvPolynomial.map f (SEAElkiesPartialSemantics.mixed dx dy P) := by
  unfold SEAElkiesPartialSemantics.mixed
  rw [map_iterate,map_iterate]

theorem map_sparse {S : Type*} [CommRing S] (f : R →+* S) (c : Int →+* R)
    (cells : List SEAElkiesPartialStream.Cell) :
    MvPolynomial.map f (SEAElkiesPartialSemantics.polynomial c cells)=SEAElkiesPartialSemantics.polynomial (f.comp c) cells := by
  induction cells with
  | nil => exact map_zero _
  | cons cell rest ih =>
      simp only [SEAElkiesPartialSemantics.polynomial,map_add,ih,SEAEtaSparsePartials59.term,
        map_mul,map_pow,MvPolynomial.map_C,MvPolynomial.map_X,RingHom.comp_apply]

def first : DualNumber F →+* F where
  toFun := TrivSqZeroExt.fst
  map_one' := rfl
  map_zero' := rfl
  map_add' := fun _ _ => rfl
  map_mul' := fun _ _ => rfl

def coefficients (c : A →+* F) : A →+* DualNumber F :=
  (TrivSqZeroExt.inlHom (R := F) (M := F)).comp c

noncomputable def polynomial (c : A →+* F) (P : MvPolynomial (Fin 2) A) (x dx y dy : F) : DualNumber F :=
  MvPolynomial.eval₂ (coefficients c) (fun i => if i=0 then ⟨x,dx⟩ else ⟨y,dy⟩) P

theorem polynomial_dual (c : A →+* F) (P : MvPolynomial (Fin 2) A) (x dx y dy : F) :
    polynomial c P x dx y dy=
      ⟨MvPolynomial.eval₂ c (fun i => if i=0 then x else y) P,
        MvPolynomial.eval₂ c (fun i => if i=0 then x else y) (MvPolynomial.pderiv 0 P)*dx+
          MvPolynomial.eval₂ c (fun i => if i=0 then x else y) (MvPolynomial.pderiv 1 P)*dy⟩ := by
  induction P using MvPolynomial.induction_on with
  | C a =>
      simp [polynomial,coefficients,TrivSqZeroExt.inl]
      rfl
  | add P Q hp hq =>
      simp only [polynomial,MvPolynomial.eval₂_add] at hp hq ⊢
      rw [hp,hq]
      apply TrivSqZeroExt.ext
      · rfl
      · change (_+_)+(_+_)=_
        simp only [TrivSqZeroExt.snd_mk,map_add,MvPolynomial.eval₂_add]
        ring
  | mul_X P i hp =>
      simp only [polynomial,MvPolynomial.eval₂_mul,MvPolynomial.eval₂_X] at hp ⊢
      rw [hp]
      fin_cases i
      all_goals
        apply TrivSqZeroExt.ext
        · rfl
        · simp only [TrivSqZeroExt.snd_mk,MvPolynomial.pderiv_mul,MvPolynomial.pderiv_X,Pi.single_apply,
            MvPolynomial.eval₂_add,MvPolynomial.eval₂_mul,MvPolynomial.eval₂_X]
          norm_num
          change _*_+_*_=_
          simp only [MulOpposite.unop_op]
          ring

def expression (f : R →+* DualNumber F) : Expression R → DualNumber F
  | .atom a => f a
  | .add a b => expression f a+expression f b
  | .mul a b => expression f a*expression f b
  | .neg a => -expression f a
  | .inv a => (expression f a)⁻¹

theorem expression_jet (f : R →+* DualNumber F) (e : Expression R) :
    SEATangentPartialInstance.translate
      (SEAFieldJet59.evaluate (first.comp f) (fun r => (f r).snd) e)=expression f e := by
  induction e with
  | atom r => rfl
  | add a b ha hb => rw [SEAFieldJet59.evaluate,SEATangentPartialInstance.translate_add,ha,hb]; rfl
  | mul a b ha hb => rw [SEAFieldJet59.evaluate,SEATangentPartialInstance.translate_mul,ha,hb]; rfl
  | neg a ha => rw [SEAFieldJet59.evaluate,SEARegularJetInstance.translate_neg,ha]; rfl
  | inv a ha => rw [SEAFieldJet59.evaluate,SEARegularJetInstance.translate_inverse,ha]; rfl

theorem expression_power (f : R →+* DualNumber F) (a : Expression R) (n : Nat) :
    expression f (SEAEtaRationalPolynomial59.power a n)=(expression f a)^n := by
  induction n with
  | zero => simp [SEAEtaRationalPolynomial59.power,expression]
  | succ n ih =>
      change expression f (SEAEtaRationalPolynomial59.power a n)*expression f a=(expression f a)^(n+1)
      rw [ih,pow_succ]

theorem expression_sum (f : R →+* DualNumber F) (terms : List (Expression R)) :
    expression f (SEAEtaRationalPolynomial59.listSum terms)=(terms.map (expression f)).sum := by
  induction terms with
  | nil => simp [SEAEtaRationalPolynomial59.listSum,expression]
  | cons a rest ih =>
      change expression f a+expression f (SEAEtaRationalPolynomial59.listSum rest)=_
      rw [ih]
      rfl

theorem expression_polynomial (c : A →+* R) (f : R →+* DualNumber F)
    (P : MvPolynomial (Fin 2) A) (x y : Expression R) :
    expression f (SEAEtaRationalPolynomial59.polynomialAt c P x y)=
      MvPolynomial.eval₂ (f.comp c) (fun i => if i=0 then expression f x else expression f y) P := by
  classical
  unfold SEAEtaRationalPolynomial59.polynomialAt
  rw [expression_sum,List.map_map]
  simp only [Function.comp_def,expression,expression_power]
  rw [Finset.sum_map_toList,MvPolynomial.eval₂_eq']
  apply Finset.sum_congr rfl
  intro m _
  simp only [Fin.prod_univ_two,ite_true,one_ne_zero,ite_false,RingHom.comp_apply]
  ring

theorem expression_partial (c : A →+* R) (f : R →+* DualNumber F)
    (P : MvPolynomial (Fin 2) A) (x y : Expression R) (dx dy : Nat) :
    expression f (SEAEtaRationalPolynomial59.partialAt c P x y dx dy)=
      MvPolynomial.eval₂ (f.comp c) (fun i => if i=0 then expression f x else expression f y)
        ((MvPolynomial.pderiv 0)^[dx] ((MvPolynomial.pderiv 1)^[dy] P)) :=
  expression_polynomial c f _ x y

theorem expression_tangent (f : R →+* DualNumber F) (direction : R → Expression R)
    (compatible : ∀ r, value (first.comp f) (direction r)=(f r).snd) (e : Expression R) :
    (expression f e).snd=value (first.comp f) (SEAFieldJet59.tangentExpression direction e) := by
  rw [SEAFieldJet59.tangent_expression_value]
  have same : (fun r => value (first.comp f) (direction r))=(fun r => (f r).snd) := funext compatible
  rw [same]
  exact (congrArg TrivSqZeroExt.snd (expression_jet f e)).symm

end Cryptopals.SEARegularDualCalculus
