import SEARegularDualCalculus
import SEARegularTargetSemantics
import SEAEtaRegularProgram59

set_option autoImplicit false
set_option maxHeartbeats 2400000
set_option maxRecDepth 10000

/-! The actual matrix, mixed-partial convention and literal regular
arithmetic are connected to the existing rational-expression paper model.
Dual evaluation supplies exactly its formal forward derivative. -/
namespace Cryptopals.SEARegularTargetAlgebra

open MvPolynomial SEARegularTargetProgram SEARegularDualCalculus
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAEtaRationalPolynomial59
open scoped RightActions

noncomputable def relation (input : List (List Int)) : MvPolynomial (Fin 2) Int :=
  SEAElkiesPartialSemantics.polynomial (RingHom.id Int) (SEAElkiesPartialLayout.cells 0 input)

theorem matrix_partial {S : Type*} [CommRing S] (input : List (List Int)) (x y : S) (dx dy : Nat) :
    SEAEtaSparsePartials59.evalAt
      (SEAElkiesPartialSemantics.mixed dx dy
        (SEAElkiesPartialSemantics.polynomial (Int.castRingHom S) (SEAElkiesPartialLayout.cells 0 input))) x y=
      MvPolynomial.eval₂ (Int.castRingHom S) (fun i => if i=0 then x else y)
        ((pderiv 0)^[dx] ((pderiv 1)^[dy] (relation input))) := by
  have same : SEAElkiesPartialSemantics.polynomial (Int.castRingHom S) (SEAElkiesPartialLayout.cells 0 input)=
      MvPolynomial.map (Int.castRingHom S) (relation input) :=
    (map_sparse (Int.castRingHom S) (RingHom.id Int) _).symm
  rw [same,map_mixed,mixed_order]
  unfold SEAEtaSparsePartials59.evalAt
  exact (MvPolynomial.eval₂_eq_eval_map _ _ _).symm

noncomputable def scalarArithmetic {F : Type} [Field F] (P : MvPolynomial (Fin 2) Int) : PureArithmetic F where
  constant := Int.cast
  unary := fun op x => match op with
    | .neg => -x
    | .inverse => x⁻¹
    | .guard => x
    | .power n => x^n
  binary := fun op x y => match op with
    | .add => x+y
    | .sub => x-y
    | .mul => x*y
    | .div => x/y
    | .partialDerivative dx dy => MvPolynomial.eval₂ (Int.castRingHom F) (fun i => if i=0 then x else y)
        ((pderiv 0)^[dx] ((pderiv 1)^[dy] P))

noncomputable def dualArithmetic {F : Type} [Field F] (P : MvPolynomial (Fin 2) Int) : PureArithmetic (DualNumber F) where
  constant := Int.cast
  unary := fun op x => match op with
    | .neg => -x
    | .power n => x^n
    | .inverse => x⁻¹
    | .guard => x
  binary := fun op x y => match op with
    | .add => x+y
    | .sub => x-y
    | .mul => x*y
    | .div => x*y⁻¹
    | .partialDerivative dx dy => MvPolynomial.eval₂ (Int.castRingHom (DualNumber F)) (fun i => if i=0 then x else y)
        ((pderiv 0)^[dx] ((pderiv 1)^[dy] P))

theorem source_scalar (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) :
    SEARegularScalarInstance.mathematical p input=scalarArithmetic (F := ZMod p) (relation input) := by
  unfold SEARegularScalarInstance.mathematical scalarArithmetic
  congr 1
  funext op x y
  cases op <;> try rfl
  exact matrix_partial input x y _ _

theorem source_jet (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) :
    SEARegularJetInstance.mathematical p input=dualArithmetic (F := ZMod p) (relation input) := by
  unfold SEARegularJetInstance.mathematical dualArithmetic
  congr 1
  funext op x y
  cases op <;> try rfl
  exact matrix_partial input x y _ _

theorem generic_scalar_arithmetic (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) :
    SEAScalarTargetWork.mathematical p input=
      SEAElkiesProposalProgram59.fieldArithmetic (Int.castRingHom (ZMod p)) (relation input) := by
  unfold SEAScalarTargetWork.mathematical SEAElkiesProposalProgram59.fieldArithmetic
  congr 1
  funext x y dx dy
  exact matrix_partial input x y dx dy

structure Preserves {T U : Type} (source : PureArithmetic T) (target : PureArithmetic U) (f : T → U) : Prop where
  constant : ∀ n, f (source.constant n)=target.constant n
  unary : ∀ op x, f (source.unary op x)=target.unary op (f x)
  binary : ∀ op x y, f (source.binary op x y)=target.binary op (f x) (f y)

theorem difference_map {T U : Type} (source : PureArithmetic T) (target : PureArithmetic U) (f : T → U)
    (same : Preserves source target f) (s : Nat) (g j : T) :
    f (difference source s g j)=difference target s (f g) (f j) := by
  simp only [difference,same.constant,same.binary]

theorem fourth_map {T U : Type} (source : PureArithmetic T) (target : PureArithmetic U) (f : T → U)
    (same : Preserves source target f) (ell s : Nat) (g j : T) :
    f (fourth source ell s g j)=fourth target ell s (f g) (f j) := by
  simp only [fourth,difference,same.constant,same.unary,same.binary]

def signedConstant {R : Type*} [CommRing R] (n : Int) : Expr R :=
  if n<0 then -(natural n.natAbs) else natural n.natAbs

theorem signed_natural {R : Type*} [CommRing R] (n : Nat) : signedConstant (R := R) (n : Int)=natural n := by
  simp [signedConstant]

theorem signed_negative {R : Type*} [CommRing R] (n : Nat) (positive : 0<n) :
    signedConstant (R := R) (-(n : Int))= -(natural n) := by
  have negative : -(n : Int)<0 := by omega
  simp only [signedConstant,negative,ite_true,Int.natAbs_neg,Int.natAbs_natCast]

noncomputable def expressionArithmetic (P : MvPolynomial (Fin 2) Int) :
    PureArithmetic (Expr (SEAEtaRationalDirection59.Ring (A := Int))) where
  constant := signedConstant
  unary := fun op x => match op with
    | .neg => -x
    | .inverse => x⁻¹
    | .guard => x
    | .power n => SEAEtaRationalPolynomial59.power x n
  binary := fun op x y => match op with
    | .add => x+y
    | .sub => x-y
    | .mul => x*y
    | .div => x/y
    | .partialDerivative dx dy => partialAt SEAEtaRationalDirection59.lift P x y dx dy

theorem difference_expression (P : MvPolynomial (Fin 2) Int) (s : Nat) :
    difference (expressionArithmetic P) s SEAEtaRationalDirection59.eta SEAEtaRationalDirection59.j=
      SEAEtaRegularProgram59.h P s := by
  simp only [difference,expressionArithmetic,signed_natural]
  rfl

theorem fourth_expression (P : MvPolynomial (Fin 2) Int) (ell s : Nat) (positive : 0<s) :
    fourth (expressionArithmetic P) ell s SEAEtaRationalDirection59.eta SEAEtaRationalDirection59.j=
      SEAEtaRegularProgram59.fourth P ell s := by
  unfold fourth
  simp only [expressionArithmetic,signed_negative s positive,signed_natural]
  rfl

end Cryptopals.SEARegularTargetAlgebra
