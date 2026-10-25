import P256DoubleSource
import P256PointTransfers
import P256PointScheduleBounds

set_option autoImplicit false

/-! Every reached dataflow state is bounded, including scratch-bank kills,
stored temporaries and outputs. Complete source success is derived, and
the literal callee/MOV theorems cover each expanded instruction prefix. -/
namespace Cryptopals.P256DoublePrefixes

open P256PointAlgebra P256PointSchedule P256CarryLimb

theorem word_operations_closed :
    OpRel (fun left right : Words => left = right ∧ bounded left) P256RawPointOps.words P256RawPointOps.words := by
  constructor
  · intro a b c d left right
    exact ⟨congrArg₂ P256InternalMulCorrect.multiply left.1 right.1, (P256InternalMulCorrect.multiply_contract a b left.2 right.2).1⟩
  · intro a b input
    exact ⟨congrArg P256SquareCorrect.internalSquare input.1, (P256SquareCorrect.internal_contract a input.2).1⟩
  · intro a b c d left right
    exact ⟨congrArg₂ P256InlineCorrect.add left.1 right.1, (P256InlineCorrect.add_contract a b left.2 right.2).1⟩
  · intro a b input
    exact ⟨congrArg P256InlineCorrect.double input.1, (P256InlineCorrect.double_contract a input.2).1⟩
  · intro a b c d left right
    exact ⟨congrArg₂ P256PointPrimitiveAPI.subtract left.1 right.1, (P256PointPrimitiveAPI.subtract_contract a b left.2 right.2).1⟩
  · intro a b input
    exact ⟨congrArg P256PointPrimitiveAPI.half input.1, (P256PointPrimitiveAPI.half_contract a input.2).1⟩

theorem every_word_prefix (input : Point Words) (within : bounded input.x ∧ bounded input.y ∧ bounded input.z) (count : Nat) :
    ∃ state, run P256RawPointOps.words (P256DoubleProgram.program.take count) (initial P256PointPrimitiveAPI.zeros input) = some state ∧
      P256PointScheduleBounds.Bounded bounded state := by
  obtain ⟨finalState, executed, _⟩ := P256DoubleSource.complete_schedule_succeeds P256RawPointOps.words P256PointPrimitiveAPI.zeros input
  exact P256PointScheduleBounds.every_prefix_bound bounded P256RawPointOps.words word_operations_closed _ _ finalState
    (P256PointScheduleBounds.initial_bound bounded _ input P256PointPrimitiveAPI.zeros_bounded within) executed count

theorem every_integer_prefix (input : Point Nat)
    (within : input.x < P256CarryFault.limbModulus ∧ input.y < P256CarryFault.limbModulus ∧ input.z < P256CarryFault.limbModulus) (count : Nat) :
    ∃ state, run P256RawPointOps.integers (P256DoubleProgram.program.take count) (initial 0 input) = some state ∧
      P256PointScheduleBounds.Bounded (fun value => value < P256CarryFault.limbModulus) state := by
  obtain ⟨finalState, executed, _⟩ := P256DoubleSource.complete_schedule_succeeds P256RawPointOps.integers 0 input
  exact P256PointScheduleBounds.every_prefix_bound _ P256RawPointOps.integers P256RawPointOps.integer_primitive_bounds _ _ finalState
    (P256PointScheduleBounds.initial_bound _ 0 input (by decide) within) executed count

def arithmeticCost : Instruction → Nat
  | .call .multiply => 156
  | .call .square => 119
  | .call .half => 20
  | .call _ => 19
  | _ => 0

def transferCost : Instruction → Nat
  | .call _ => 0
  | _ => 4

theorem expanded_instruction_counts :
    (P256DoubleProgram.program.map arithmeticCost).sum = 1310 ∧
      (P256DoubleProgram.program.map transferCost).sum = 116 ∧
      (P256DoubleProgram.program.map (fun instruction => arithmeticCost instruction + transferCost instruction)).sum = 1426 := by decide

end Cryptopals.P256DoublePrefixes
