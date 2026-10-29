import SEARegularTargetAlgebra

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! The literal regular tangent program evaluates the established finite
rational expression and its formal derivative, in every prime field.
Analytic interpretation at a pole is not assumed. -/
namespace Cryptopals.SEARegularTargetDerivative

open MvPolynomial SEARegularTargetProgram SEARegularTargetAlgebra SEARegularDualCalculus
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAEtaRationalPolynomial59
open SEAEtaRationalDirection59
open scoped RightActions

variable {F : Type} [Field F]

theorem signed_value (f : Ring (A := Int) →+* F) (n : Int) : value f (signedConstant n)=(n : F) := by
  cases n with
  | ofNat n => simp [signedConstant,natural,value]
  | negSucc n => simp [signedConstant,natural,value]

theorem signed_expression (f : Ring (A := Int) →+* DualNumber F) (n : Int) :
    expression f (signedConstant n)=(n : DualNumber F) := by
  cases n with
  | ofNat n =>
      change expression f (signedConstant (n : Int))=((n : Int) : DualNumber F)
      rw [signed_natural]
      simp [natural,expression]
  | negSucc n => simp [signedConstant,natural,expression]

theorem value_preserves (P : MvPolynomial (Fin 2) Int) (x y : F) :
    Preserves (expressionArithmetic P) (scalarArithmetic P)
      (value (evaluation (Int.castRingHom F) x y)) := by
  let f := evaluation (Int.castRingHom F) x y
  have coeff : f.comp lift=Int.castRingHom F := Subsingleton.elim _ _
  refine ⟨signed_value f,?_,?_⟩
  · intro op a
    cases op <;> simp [expressionArithmetic,scalarArithmetic,value_power]
  · intro op a b
    cases op with
    | add => rfl
    | sub => exact value_sub f a b
    | mul => rfl
    | div => exact value_div f a b
    | partialDerivative dx dy =>
        simpa only [expressionArithmetic,scalarArithmetic,coeff] using value_partial_at lift f P a b dx dy

theorem expression_preserves (P : MvPolynomial (Fin 2) Int) (f : Ring (A := Int) →+* DualNumber F) :
    Preserves (expressionArithmetic P) (dualArithmetic P) (expression f) := by
  have coeff : f.comp lift=Int.castRingHom (DualNumber F) := Subsingleton.elim _ _
  refine ⟨signed_expression f,?_,?_⟩
  · intro op a
    cases op <;> simp [expressionArithmetic,dualArithmetic,expression,expression_power]
  · intro op a b
    cases op <;> try rfl
    · change expression f a+ -expression f b=expression f a-expression f b
      exact (sub_eq_add_neg _ _).symm
    · simpa only [expressionArithmetic,dualArithmetic,coeff] using expression_partial lift f P a b _ _

noncomputable def seed (x dx y dy : F) : Ring (A := Int) →+* DualNumber F :=
  evaluation (coefficients (Int.castRingHom F)) ⟨x,dx⟩ ⟨y,dy⟩

theorem seed_polynomial (x dx y dy : F) (r : Ring (A := Int)) :
    seed x dx y dy r=polynomial (Int.castRingHom F) (SEAEtaBivariateNorm59.asBivariate r) x dx y dy :=
  (SEAEtaBivariateNorm59.as_bivariate_value (coefficients (Int.castRingHom F)) r ⟨x,dx⟩ ⟨y,dy⟩).symm

theorem seed_first (x dx y dy : F) :
    first.comp (seed x dx y dy)=evaluation (Int.castRingHom F) x y := by
  apply RingHom.ext
  intro r
  change (seed x dx y dy r).fst=_
  rw [seed_polynomial,polynomial_dual]
  exact SEAEtaBivariateNorm59.as_bivariate_value (Int.castRingHom F) r x y

theorem seed_arguments (x dx y dy : F) :
    expression (seed x dx y dy) eta=⟨x,dx⟩ ∧ expression (seed x dx y dy) j=⟨y,dy⟩ := by
  constructor
  · change Polynomial.eval₂ (Polynomial.eval₂RingHom (coefficients (Int.castRingHom F)) (⟨y,dy⟩ : DualNumber F))
      (⟨x,dx⟩ : DualNumber F) Polynomial.X=(⟨x,dx⟩ : DualNumber F)
    exact Polynomial.eval₂_X _ _
  · change Polynomial.eval₂ (Polynomial.eval₂RingHom (coefficients (Int.castRingHom F)) (⟨y,dy⟩ : DualNumber F))
      (⟨x,dx⟩ : DualNumber F) (Polynomial.C Polynomial.X)=(⟨y,dy⟩ : DualNumber F)
    exact (Polynomial.eval₂_C _ _ (a := Polynomial.X)).trans (Polynomial.eval₂_X _ _)

theorem expression_first (f : Ring (A := Int) →+* DualNumber F) (e : Expr (Ring (A := Int))) :
    (expression f e).fst=value (first.comp f) e := by
  rw [← expression_jet]
  exact SEAFieldJet59.evaluate_value _ _ e

theorem seed_direction (x y : F) (dx dy : Expr (Ring (A := Int))) (r : Ring (A := Int)) :
    value (first.comp (seed x (value (evaluation (Int.castRingHom F) x y) dx)
      y (value (evaluation (Int.castRingHom F) x y) dy))) (direction dx dy r)=
      (seed x (value (evaluation (Int.castRingHom F) x y) dx)
        y (value (evaluation (Int.castRingHom F) x y) dy) r).snd := by
  rw [seed_first,seed_polynomial,polynomial_dual]
  exact evaluated_direction (Int.castRingHom F) x y dx dy r

theorem difference_value (P : MvPolynomial (Fin 2) Int) (s : Nat) (x y : F) :
    difference (scalarArithmetic P) s x y=value (evaluation (Int.castRingHom F) x y) (SEAEtaRegularProgram59.h P s) := by
  have mapped := difference_map _ _ _ (value_preserves P x y) s eta j
  rw [difference_expression] at mapped
  obtain ⟨hx,hy⟩ := argument_values (Int.castRingHom F) x y
  simpa only [hx,hy] using mapped.symm

theorem fourth_value_and_derivative (P : MvPolynomial (Fin 2) Int) (ell s : Nat) (positive : 0<s) (x y : F) :
    let f := evaluation (Int.castRingHom F) x y
    let result := fourth (dualArithmetic P) ell s
      ⟨x,value f (SEAEtaRegularProgram59.etaDot P s)⟩ ⟨y,-y⟩
    result.fst=value f (SEAEtaRegularProgram59.fourth P ell s) ∧
      result.snd=value f (SEAEtaRegularProgram59.fourthDot P ell s) := by
  dsimp only
  let f := evaluation (Int.castRingHom F) x y
  let dx := SEAEtaRegularProgram59.etaDot P s
  let dy := -(j (A := Int))
  let phi := seed x (value f dx) y (value f dy)
  have dy_value : value f dy= -y := by simp [dy,f,argument_values]
  have mapped := fourth_map _ _ _ (expression_preserves P phi) ell s eta j
  rw [fourth_expression P ell s positive] at mapped
  obtain ⟨hx,hy⟩ := seed_arguments x (value f dx) y (value f dy)
  rw [hx,hy,dy_value] at mapped
  rw [← mapped]
  constructor
  · rw [expression_first,seed_first]
  · have result := expression_tangent phi (direction dx dy) (seed_direction x y dx dy)
      (SEAEtaRegularProgram59.fourth P ell s)
    rw [seed_first] at result
    exact result

end Cryptopals.SEARegularTargetDerivative
