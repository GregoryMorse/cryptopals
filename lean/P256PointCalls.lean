import P256RawPointOps
import P256PointSchedule

set_option autoImplicit false

/-! Every point-schedule call is linked to the full literal arithmetic
program on arbitrary bounded physical registers, with all micro-prefix
bounds. Output-bank invalidation in the schedule needs no other frame fact. -/
namespace Cryptopals.P256PointCalls

open P256CarryLimb WordRegisterViews
open P256PointSchedule (Call Bank)
open WordRegisterControl

def literal : Call → List Instruction
  | .multiply => P256InternalMulProgram.program.map Instruction.core
  | .square => P256InternalSquareProgram.program.map Instruction.core
  | .add => P256InlinePrograms.addProgram.map Instruction.core
  | .double => P256InlinePrograms.doubleProgram.map Instruction.core
  | .subtract => P256SubProgram.program
  | .half => P256HalfProgram.program

def value : Call → Nat → Nat → Nat
  | .multiply, left, right => P256RawPointOps.multiply left right
  | .square, left, _ => P256RawPointOps.multiply left left
  | .add, left, right => P256RawAddition.addValue left right
  | .double, left, _ => P256RawAddition.addValue left left
  | .subtract, left, right => P256RawSubtraction.rawValue left right
  | .half, left, _ => P256HalfWords.halfValue left

def outputBank : Call → Bank
  | .add | .double => .right
  | _ => .left

def view (state : WordRegisterMachine.State) : Bank → Words
  | .left => words4 state 6 7 8 9
  | .right => words4 state 10 11 12 13

theorem core_check (code : List WordRegisterMachine.Instruction) :
    codeCheck radix (code.map Instruction.core) = WordRegisterBounds.codeCheck radix code := by
  induction code with
  | nil => rfl
  | cons first rest ih => simpa only [codeCheck, WordRegisterBounds.codeCheck, List.map_cons, List.all_cons, instructionCheck] using congrArg (fun checked => WordRegisterBounds.instructionCheck radix first && checked) ih

theorem operands_checked (call : Call) : codeCheck radix (literal call) = true := by
  cases call with
  | multiply => rw [literal, core_check]; exact P256InternalMulCorrect.source_operands_checked
  | square => rw [literal, core_check]; exact P256SquareCorrect.internal_operands_checked
  | add => rw [literal, core_check]; exact P256InlineCorrect.add_operands_checked
  | double => rw [literal, core_check]; exact P256InlineCorrect.double_operands_checked
  | subtract => exact P256SubLimb.operands_checked
  | half => exact P256HalfLimb.operands_checked

theorem every_instruction_prefix (call : Call) (state : State)
    (within : WordRegisterBounds.Bounded radix state.core) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix ((literal call).take count) state).core :=
  prefix_bound radix (literal call) state count (by decide) P256HalfWords.radix_even within (operands_checked call)

theorem complete_bound (call : Call) (state : State) (within : WordRegisterBounds.Bounded radix state.core) :
    WordRegisterBounds.Bounded radix (run radix (literal call) state).core := by
  have result := every_instruction_prefix call state within (literal call).length
  simpa only [List.take_length] using result

theorem view_bound (state : WordRegisterMachine.State) (within : WordRegisterBounds.Bounded radix state) (bank : Bank) :
    bounded (view state bank) := by
  cases bank
  · exact P256PointPrimitiveAPI.view_bounded state 6 7 8 9 within
  · exact P256PointPrimitiveAPI.view_bounded state 10 11 12 13 within

theorem complete_contract (call : Call) (state : State) (within : WordRegisterBounds.Bounded radix state.core) :
    bounded (view (run radix (literal call) state).core (outputBank call)) ∧
      pack (view (run radix (literal call) state).core (outputBank call)) =
        value call (pack (view state.core .left)) (pack (view state.core .right)) := by
  have left := view_bound state.core within .left
  have right := view_bound state.core within .right
  refine ⟨view_bound _ (complete_bound call state within) _, ?_⟩
  cases call with
  | multiply =>
      simp only [literal, core_projection, outputBank, view, value]
      exact (P256InternalMulCorrect.source_contract state.core left right).2
  | square =>
      simp only [literal, core_projection, outputBank, view, value]
      have law := (P256SquareSource.internal_contract state.core left).2
      simpa only [P256SquareSource.value, P256RawPointOps.multiply, Nat.pow_two, P256MontgomeryFold.prime] using law
  | add =>
      simp only [literal, core_projection, outputBank, view, value]
      exact (P256InlineCorrect.source_add_contract state.core left right).2
  | double =>
      simp only [literal, core_projection, outputBank, view, value, P256RawAddition.double_eq]
      exact (P256InlineCorrect.source_double_contract state.core left).2
  | subtract => exact P256SubLimb.source_contract state left right
  | half => exact (P256HalfLimb.source_contract state left).2

set_option maxRecDepth 4096 in
theorem instruction_counts : (literal .multiply).length = 156 ∧ (literal .square).length = 119 ∧
    (literal .add).length = 19 ∧ (literal .double).length = 19 ∧
    (literal .subtract).length = 19 ∧ (literal .half).length = 20 := by
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

end Cryptopals.P256PointCalls
