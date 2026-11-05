import SEAProgramCheckedSemantics
import SEAUnitCheckedPolynomial
import SEAGenericTargetProgram

set_option autoImplicit false
set_option Elab.async false

/-! A value decoder plus actual division-unit certificates discharges
checked rational-program semantics over a commutative quotient ring.
No cancellation of a bad intermediate denominator is allowed. -/
namespace Cryptopals.SEAProgramCheckedRing

open SEAProgramWork SEAProgramCheckedSemantics SEAUnitCheckedExpression59 SEAUnitCheckedPolynomial
open SEAElkiesProposalProgram59 SEAEtaRationalExpression59 SEAElkiesRationalKernel59

variable {A R Q T S : Type} [CommRing A] [CommRing R] [CommRing Q]

noncomputable def ringArithmetic (coefficients : A→+*Q) (polynomial : MvPolynomial (Fin 2) A) : SEAElkiesProposalProgram59.Arithmetic Q where
  natural := Nat.cast
  add := (·+·)
  sub := (·-·)
  mul := (·*·)
  div := fun x y => x*Ring.inverse y
  neg := Neg.neg
  power := (·^·)
  modularPartial := fun x y dx dy => MvPolynomial.eval₂ coefficients (fun i => if i=0 then x else y)
    ((MvPolynomial.pderiv 0)^[dx] ((MvPolynomial.pderiv 1)^[dy] polynomial))

theorem constant_value (coefficients : A→+*Q) (polynomial : MvPolynomial (Fin 2) A) (n : Int) :
    (SEAGenericTargetProgram.pureArithmetic (ringArithmetic coefficients polynomial)).constant n=(n : Q) := by
  cases n with
  | ofNat n => simp [SEAGenericTargetProgram.pureArithmetic,ringArithmetic]
  | negSucc n =>
      have law : -((n+1 : Nat) : Int)=Int.negSucc n := by omega
      have mapped := congrArg (fun z : Int => (z : Q)) law
      simpa only [SEAGenericTargetProgram.pureArithmetic,ringArithmetic,Int.negSucc_lt_zero,ite_true,
        Int.natAbs_negSucc,Int.cast_neg,Int.cast_natCast] using mapped

theorem checked_constant (coefficients : A→+*R) (f : R→+*Q) (polynomial : MvPolynomial (Fin 2) A) (n : Int) :
    checkedValue f ((SEAGenericTargetProgram.pureArithmetic (expressionArithmetic coefficients polynomial)).constant n)=
      some (n : Q) := by
  cases n with
  | ofNat n =>
      have nonnegative : ¬((n : Int)<0) := by omega
      simp [SEAGenericTargetProgram.pureArithmetic,expressionArithmetic,natural,nonnegative,checkedValue]
  | negSucc n =>
      have law : -((n+1 : Nat) : Int)=Int.negSucc n := by omega
      have mapped := congrArg (fun z : Int => (z : Q)) law
      have scalar : -((n+1 : Nat) : Q)=(Int.negSucc n : Q) := by
        simpa only [Int.cast_neg,Int.cast_natCast] using mapped
      simpa only [SEAGenericTargetProgram.pureArithmetic,expressionArithmetic,natural,Int.negSucc_lt_zero,
        ite_true,Int.natAbs_negSucc,checkedValue,map_natCast] using congrArg some scalar

theorem checked_meaning (ops : SEAProgramWork.Arithmetic T S) (coefficients : A→+*R) (f : R→+*Q)
    (polynomial : MvPolynomial (Fin 2) A) (decode : T→Q)
    (meaning : SEAProgramSemantics.Meaning ops
      (SEAGenericTargetProgram.pureArithmetic (ringArithmetic (f.comp coefficients) polynomial)) decode)
    (divisionUnit : ∀ x y state answer,(ops.binary .div x y state).value=some answer → IsUnit (decode y))
    (noInverse : ∀ x state answer,(ops.unary .inverse x state).value=some answer → False)
    (noGuard : ∀ x state answer,(ops.unary .guard x state).value=some answer → False) :
    SEAProgramCheckedSemantics.Meaning ops
      (SEAGenericTargetProgram.pureArithmetic (expressionArithmetic coefficients polynomial)) f decode where
  constant := by
    intro n state answer returned
    have same := meaning.constant n state answer returned
    rw [constant_value] at same
    rw [same]
    exact checked_constant coefficients f polynomial n
  unary := by
    intro operation x expression state answer checked returned
    cases operation with
    | neg =>
        have same := meaning.unary .neg x state answer returned
        change decode answer= -decode x at same
        rw [same]
        exact checked_neg f expression (decode x) checked
    | power exponent =>
        have same := meaning.unary (.power exponent) x state answer returned
        change decode answer=(decode x)^exponent at same
        rw [same]
        exact checked_power f expression (decode x) checked exponent
    | inverse => exact False.elim (noInverse x state answer returned)
    | guard => exact False.elim (noGuard x state answer returned)
  binary := by
    intro operation x y left right state answer leftChecked rightChecked returned
    cases operation with
    | add =>
        have same := meaning.binary .add x y state answer returned
        change decode answer=decode x+decode y at same
        rw [same]
        exact checked_add f left right (decode x) (decode y) leftChecked rightChecked
    | sub =>
        have same := meaning.binary .sub x y state answer returned
        change decode answer=decode x-decode y at same
        rw [same]
        exact checked_sub f left right (decode x) (decode y) leftChecked rightChecked
    | mul =>
        have same := meaning.binary .mul x y state answer returned
        change decode answer=decode x*decode y at same
        rw [same]
        exact checked_mul f left right (decode x) (decode y) leftChecked rightChecked
    | div =>
        have same := meaning.binary .div x y state answer returned
        change decode answer=decode x*Ring.inverse (decode y) at same
        rw [same]
        exact checked_div f left right (decode x) (decode y) _ leftChecked rightChecked
          (by rw [mul_comm]; exact Ring.inverse_mul_cancel _ (divisionUnit x y state answer returned))
    | partialDerivative dx dy =>
        have same := meaning.binary (.partialDerivative dx dy) x y state answer returned
        change decode answer=MvPolynomial.eval₂ (f.comp coefficients) (fun i => if i=0 then decode x else decode y)
          ((MvPolynomial.pderiv 0)^[dx] ((MvPolynomial.pderiv 1)^[dy] polynomial)) at same
        rw [same]
        exact checked_partial coefficients f polynomial left right (decode x) (decode y) leftChecked rightChecked dx dy

end Cryptopals.SEAProgramCheckedRing
