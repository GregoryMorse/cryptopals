import SEAFieldJetAnalytic59
import SEAEtaBivariateNorm59
import SEAEtaRationalPolynomial59
import SEAEtaPartialCalculus59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Compile the two-variable chain rule for every atomic nested
polynomial. This supplies the actual derivative directions used by the
regular signed target program, including its third modular partials. -/
namespace Cryptopals.SEAEtaRationalDirection59

open Polynomial MvPolynomial
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAEtaRationalPolynomial59
open SEAElkiesRationalGuards59
open SEAEtaBivariateNorm59

variable {A : Type*} [CommRing A]

abbrev Ring := Polynomial (Polynomial A)

noncomputable def lift : A →+* Ring (A := A) := Polynomial.C.comp Polynomial.C
noncomputable def eta : Expr (Ring (A := A)) := .atom Polynomial.X
noncomputable def j : Expr (Ring (A := A)) := .atom (Polynomial.C Polynomial.X)

noncomputable def evaluation {F : Type*} [CommRing F] (c : A →+* F) (x y : F) : Ring (A := A) →+* F :=
  Polynomial.eval₂RingHom (Polynomial.eval₂RingHom c y) x

noncomputable def direction (dx dy : Expr (Ring (A := A))) (r : Ring (A := A)) : Expr (Ring (A := A)) :=
  partialAt lift (asBivariate r) eta j 1 0*dx+partialAt lift (asBivariate r) eta j 0 1*dy

theorem coefficient_evaluation {F : Type*} [Field F] (c : A →+* F) (x y : F) :
    (evaluation c x y).comp lift=c := by
  ext a
  simp [evaluation,lift]

theorem argument_values {F : Type*} [Field F] (c : A →+* F) (x y : F) :
    value (evaluation c x y) eta=x ∧ value (evaluation c x y) j=y := by
  simp [eta,j,value,evaluation]

theorem direction_good_hom {F : Type*} [Field F] (f : Ring (A := A) →+* F)
    (dx dy : Expr (Ring (A := A))) (dxGood : Good f dx) (dyGood : Good f dy)
    (r : Ring (A := A)) : Good f (direction dx dy r) := by
  apply (good_plus _ _ _).mpr
  constructor
  · exact (good_times _ _ _).mpr ⟨good_partial_at _ _ _ _ _ _ _ (good_atom _ _) (good_atom _ _),dxGood⟩
  · exact (good_times _ _ _).mpr ⟨good_partial_at _ _ _ _ _ _ _ (good_atom _ _) (good_atom _ _),dyGood⟩

theorem direction_good {F : Type*} [Field F] (c : A →+* F) (x y : F)
    (dx dy : Expr (Ring (A := A))) (dxGood : Good (evaluation c x y) dx)
    (dyGood : Good (evaluation c x y) dy) (r : Ring (A := A)) :
    Good (evaluation c x y) (direction dx dy r) := by
  apply (good_plus _ _ _).mpr
  constructor
  · exact (good_times _ _ _).mpr ⟨good_partial_at _ _ _ _ _ _ _ (good_atom _ _) (good_atom _ _),dxGood⟩
  · exact (good_times _ _ _).mpr ⟨good_partial_at _ _ _ _ _ _ _ (good_atom _ _) (good_atom _ _),dyGood⟩

theorem evaluated_direction {F : Type*} [Field F] (c : A →+* F) (x y : F)
    (dx dy : Expr (Ring (A := A))) (r : Ring (A := A)) :
    value (evaluation c x y) (direction dx dy r)=
      MvPolynomial.eval₂ c (fun i => if i=0 then x else y) (pderiv 0 (asBivariate r))*value (evaluation c x y) dx+
      MvPolynomial.eval₂ c (fun i => if i=0 then x else y) (pderiv 1 (asBivariate r))*value (evaluation c x y) dy := by
  obtain ⟨hx,hy⟩ := argument_values c x y
  simp only [direction,value_add,value_mul,value_partial_at,coefficient_evaluation,hx,hy,
    Function.iterate_one,Function.iterate_zero,Function.id_def]

theorem complex_evaluation (c : A →+* Complex) (x y : Complex) (r : Ring (A := A)) :
    evaluation c x y r=SEAEtaPartialCalculus59.value (MvPolynomial.map c (asBivariate r)) x y := by
  rw [SEAEtaPartialCalculus59.value,← MvPolynomial.eval₂_eq_eval_map]
  exact (as_bivariate_value c r x y).symm

theorem complex_atoms (c : A →+* Complex) (x y : Complex → Complex) (z kappa : Complex)
    (dx dy : Expr (Ring (A := A)))
    (hx : DifferentiableAt Complex x z) (hy : DifferentiableAt Complex y z)
    (xDot : kappa*deriv x z=value (evaluation c (x z) (y z)) dx)
    (yDot : kappa*deriv y z=value (evaluation c (x z) (y z)) dy) (r : Ring (A := A)) :
    DifferentiableAt Complex (fun w => evaluation c (x w) (y w) r) z ∧
      kappa*deriv (fun w => evaluation c (x w) (y w) r) z=
        value (evaluation c (x z) (y z)) (direction dx dy r) := by
  have source := SEAEtaPartialCalculus59.value_hasDerivAt (MvPolynomial.map c (asBivariate r))
    hx.hasDerivAt hy.hasDerivAt
  have family : (fun w => evaluation c (x w) (y w) r)=
      (fun w => SEAEtaPartialCalculus59.value (MvPolynomial.map c (asBivariate r)) (x w) (y w)) := by
    funext w
    exact complex_evaluation c (x w) (y w) r
  refine ⟨family ▸ source.differentiableAt,?_⟩
  rw [family,source.deriv,evaluated_direction]
  simp only [pderiv_map,SEAEtaPartialCalculus59.value,← MvPolynomial.eval₂_eq_eval_map]
  rw [← xDot,← yDot]
  ring

theorem expression_derivative (c : A →+* Complex) (x y : Complex → Complex) (z kappa : Complex)
    (dx dy : Expr (Ring (A := A)))
    (hx : DifferentiableAt Complex x z) (hy : DifferentiableAt Complex y z)
    (xDot : kappa*deriv x z=value (evaluation c (x z) (y z)) dx)
    (yDot : kappa*deriv y z=value (evaluation c (x z) (y z)) dy)
    (dxGood : Good (evaluation c (x z) (y z)) dx) (dyGood : Good (evaluation c (x z) (y z)) dy)
    (e : Expr (Ring (A := A))) (sourceGood : Good (evaluation c (x z) (y z)) e) :
    Good (evaluation c (x z) (y z)) (SEAFieldJet59.tangentExpression (direction dx dy) e) ∧
      kappa*deriv (fun w => value (evaluation c (x w) (y w)) e) z=
        value (evaluation c (x z) (y z)) (SEAFieldJet59.tangentExpression (direction dx dy) e) := by
  apply SEAFieldJetAnalytic59.tangent_expression_derivative
    (fun w => evaluation c (x w) (y w)) z kappa (direction dx dy)
  · intro r
    exact (complex_atoms c x y z kappa dx dy hx hy xDot yDot r).1
  · intro r
    exact (complex_atoms c x y z kappa dx dy hx hy xDot yDot r).2
  · exact direction_good c (x z) (y z) dx dy dxGood dyGood
  · exact sourceGood

end Cryptopals.SEAEtaRationalDirection59
