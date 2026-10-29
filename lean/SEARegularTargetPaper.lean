import SEARegularTargetDerivative

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! Whole regular source-result agreement with the existing paper model.
The inverse coordinate scale and all signs are retained explicitly. -/
namespace Cryptopals.SEARegularTargetPaper

open SEARegularTargetProgram SEARegularTargetAlgebra SEARegularTargetDerivative
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAEtaRationalPolynomial59
open SEAEtaRationalDirection59

variable {F : Type} [Field F]

def coordinateScale (a b : F) : F := 2*a/(3*b)
def jInvariant (a b : F) : F := 6912*a^3/(4*a^3+27*b^2)

noncomputable def paperTarget (P : MvPolynomial (Fin 2) Int) (ell s : Nat) (a b g : F) : Target F :=
  let f := evaluation (Int.castRingHom F) g (jInvariant a b)
  let q := coordinateScale a b
  ⟨value f (SEAEtaRegularProgram59.targetA P ell s)*(q⁻¹)^2,
    value f (SEAEtaRegularProgram59.targetB P ell s)*(q⁻¹)^3,
    value f (SEAEtaRegularProgram59.coordinateSum P ell s)*q⁻¹⟩

theorem preparation_values (P : MvPolynomial (Fin 2) Int) (s : Nat) (a b g : F) :
    let ready := prepare (scalarArithmetic P) s a b g
    let f := evaluation (Int.castRingHom F) g (jInvariant a b)
    ready.q=coordinateScale a b ∧ ready.j=jInvariant a b ∧
      ready.h=value f (SEAEtaRegularProgram59.h P s) ∧
      ready.gDot=value f (SEAEtaRegularProgram59.etaDot P s) ∧ ready.jDot= -(jInvariant a b) := by
  dsimp only
  refine ⟨?_,?_,?_,?_,?_⟩
  · simp [prepare,scalarArithmetic,coordinateScale]
  · simp [prepare,scalarArithmetic,jInvariant]
  · simpa [prepare,scalarArithmetic,jInvariant] using difference_value P s g (jInvariant a b)
  · have h := congrArg (fun z : F => (-(s : F)/12)*z*g) (difference_value P s g (jInvariant a b))
    simpa [prepare,scalarArithmetic,SEAEtaRegularProgram59.etaDot,argument_values,jInvariant] using h
  · simp [prepare,scalarArithmetic,jInvariant]

theorem finish_values (P : MvPolynomial (Fin 2) Int) (ell s : Nat) (q g j : F) :
    let f := evaluation (Int.castRingHom F) g j
    finishFormula (scalarArithmetic P) ell q j
      (value f (SEAEtaRegularProgram59.h P s))
      (value f (SEAEtaRegularProgram59.fourth P ell s))
      (value f (SEAEtaRegularProgram59.fourthDot P ell s))=
      ⟨value f (SEAEtaRegularProgram59.targetA P ell s)*(q⁻¹)^2,
        value f (SEAEtaRegularProgram59.targetB P ell s)*(q⁻¹)^3,
        value f (SEAEtaRegularProgram59.coordinateSum P ell s)*q⁻¹⟩ := by
  simp only [finishFormula,scalarArithmetic,SEAEtaRegularProgram59.targetA,
    SEAEtaRegularProgram59.targetB,SEAEtaRegularProgram59.coordinateSum,
    SEAEtaRegularProgram59.sixth,value_mul,value_neg,value_natural,value_power,
    value_div,value_sub,SEAEtaRegularProgram59.value_four,Int.cast_neg,Int.cast_ofNat,Int.cast_natCast]
  norm_num

theorem formula_paper (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) (ell s : Nat)
    (positive : 0<s) (a b g : ZMod p) :
    SEARegularTargetSemantics.formula p input ell s a b g=paperTarget (relation input) ell s a b g := by
  unfold SEARegularTargetSemantics.formula
  rw [source_scalar,source_jet]
  obtain ⟨hq,hj,hh,hg,hjd⟩ := preparation_values (relation input) s a b g
  dsimp only
  rw [hq,hj,hh,hg,hjd]
  obtain ⟨hv,hd⟩ := fourth_value_and_derivative (relation input) ell s positive g (jInvariant a b)
  rw [hv,hd]
  exact finish_values (relation input) ell s (coordinateScale a b) g (jInvariant a b)

theorem returned_paper (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s : Nat) (positive : 0<s) (a b g : Int) (state : SEARegularScalarInstance.State)
    (answer : Target (SEARegularScalarInstance.Scalar p))
    (returned : (SEARegularTargetWork.compute csharp p (Fact.out : Nat.Prime p).pos bits columns
      input bounded ell s a b g state).value=some answer) :
    answer.map (fun value => (value.val : ZMod p))=
      paperTarget (relation input) ell s (a : ZMod p) (b : ZMod p) (g : ZMod p) := by
  rw [SEARegularTargetSemantics.returned_formula csharp p bits columns input bounded ell s a b g state answer returned]
  exact formula_paper p input ell s positive _ _ _

end Cryptopals.SEARegularTargetPaper
