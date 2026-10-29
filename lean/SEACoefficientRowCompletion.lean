import SEACoefficientDenominatorCertificates
import SEAHeightProgramUnitValues

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! Exact return domain of every literal scalar row. The arithmetic prefix
and suffix are total; the actual manual inverse succeeds precisely for a
nonzero field denominator. No successful prefix or trace is a premise. -/
namespace Cryptopals.SEACoefficientRowCompletion

open SEAHeightProgram SEACoefficientRowPrograms SEACoefficientRowLayout

theorem returns_of_unit (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (row : Row) (input : Environment)
    (unit : (denominator row input : ZMod p)≠0) :
    ∃ answer, (compute csharp p row input ()).value=some answer := by
  obtain ⟨before,earlier⟩ := prefix_total csharp p row input
  have den := SEACoefficientDenominatorCertificates.returned_denominator csharp p row input before earlier
  have nonzero : (before (operand row) : ZMod p)≠0 := by rw [den]; exact unit
  obtain ⟨inverse,inverted,_⟩ := SEAFieldInverseWork.prime_success csharp p (before (operand row)) nonzero
  obtain ⟨answer,later⟩ := suffix_returns csharp p row (Function.update before (6+inverseIndex row) inverse)
  have body : (run (runtime csharp p) (⟨.inverse,operand row,0⟩::afterInverse row)
      (6+inverseIndex row) before ()).value=some answer := by
    rw [SEAHeightProgramUnitValues.cons_value]
    change (SEAFieldInverseWork.compute csharp p (before (operand row))).value.bind
      (fun value => (run (runtime csharp p) (afterInverse row) (6+inverseIndex row+1)
        (Function.update before (6+inverseIndex row) value) ()).value)=some answer
    rw [inverted,Option.bind_some]
    exact later
  refine ⟨answer,?_⟩
  change (run (runtime csharp p) (code row) 6 input ()).value=some answer
  rw [code_split]
  apply SEAHeightProgramUnitValues.returned_append (runtime csharp p) (beforeInverse row)
    (⟨.inverse,operand row,0⟩::afterInverse row) 6 input before answer earlier
  simpa only [prefix_length] using body

theorem returned_requires_unit (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (row : Row)
    (input answer : Environment) (returned : (compute csharp p row input ()).value=some answer) :
    (denominator row input : ZMod p)≠0 := by
  change (run (runtime csharp p) (code row) 6 input ()).value=some answer at returned
  rw [code_split] at returned
  obtain ⟨before,earlier,later⟩ := SEAHeightProgramUnitValues.returned_append_witness
    (runtime csharp p) (beforeInverse row) (⟨.inverse,operand row,0⟩::afterInverse row) 6 input answer returned
  have den := SEACoefficientDenominatorCertificates.returned_denominator csharp p row input before earlier
  rw [prefix_length,SEAHeightProgramUnitValues.cons_value] at later
  change (SEAFieldInverseWork.compute csharp p (before (operand row))).value.bind
    (fun value => (run (runtime csharp p) (afterInverse row) (6+inverseIndex row+1)
      (Function.update before (6+inverseIndex row) value) ()).value)=some answer at later
  cases found : (SEAFieldInverseWork.compute csharp p (before (operand row))).value with
  | none => simp only [found,Option.bind_none,reduceCtorEq] at later
  | some inverse =>
    intro zero
    have rejected := SEAFieldInverseWork.prime_zero_rejects csharp p (before (operand row)) (by rw [den]; exact zero)
    rw [found] at rejected
    contradiction

theorem return_iff_unit (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (row : Row) (input : Environment) :
    (∃ answer, (compute csharp p row input ()).value=some answer) ↔ (denominator row input : ZMod p)≠0 :=
  ⟨fun ⟨answer,returned⟩ => returned_requires_unit csharp p row input answer returned,
    returns_of_unit csharp p row input⟩

theorem zero_rejects (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (row : Row) (input : Environment)
    (zero : (denominator row input : ZMod p)=0) : (compute csharp p row input ()).value=none := by
  cases found : (compute csharp p row input ()).value with
  | none => rfl
  | some answer => exact False.elim ((returned_requires_unit csharp p row input answer found) zero)

end Cryptopals.SEACoefficientRowCompletion
