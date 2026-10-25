import P256PointCalls
import WordRegisterFrame

set_option autoImplicit false

/-! The actual internal multiplier preserves its four right-input words.
This is a frame theorem about every literal instruction, not an assumed
calling convention. Mixed addition needs the retained z coordinate. -/
namespace Cryptopals.P256MulRegisterFrame

open WordRegisterMachine P256CarryLimb

def untouched (code : List Instruction) (index : Nat) : Bool :=
  code.all (fun instruction => decide (index ∉ WordRegisterFrame.writes instruction))

set_option maxRecDepth 4096 in
theorem right_bank_checked :
    ∀ index ∈ ([10, 11, 12, 13] : List Nat),
      untouched P256InternalMulProgram.program index = true := by decide

theorem right_bank_unwritten (index : Nat) (lower : 10 ≤ index) (upper : index < 14)
    (instruction : Instruction) (member : instruction ∈ P256InternalMulProgram.program) :
    index ∉ WordRegisterFrame.writes instruction := by
  have indices : index ∈ ([10, 11, 12, 13] : List Nat) := by simp only [List.mem_cons]; omega
  exact of_decide_eq_true ((List.all_eq_true.mp (right_bank_checked index indices)) instruction member)

theorem every_prefix_register (state : State) (count index : Nat)
    (lower : 10 ≤ index) (upper : index < 14) :
    (run radix (P256InternalMulProgram.program.take count) state).registers index = state.registers index :=
  WordRegisterFrame.run_preserves radix state _ index
    (fun instruction member => right_bank_unwritten index lower upper instruction (List.mem_of_mem_take member))

theorem every_prefix_bank (state : State) (count : Nat) :
    P256PointCalls.view (run radix (P256InternalMulProgram.program.take count) state) .right =
      P256PointCalls.view state .right := by
  change (⟨_, _, _, _⟩ : Words) = ⟨_, _, _, _⟩
  rw [every_prefix_register state count 10 (by decide) (by decide),
    every_prefix_register state count 11 (by decide) (by decide),
    every_prefix_register state count 12 (by decide) (by decide),
    every_prefix_register state count 13 (by decide) (by decide)]

theorem complete_bank (state : State) :
    P256PointCalls.view (run radix P256InternalMulProgram.program state) .right =
      P256PointCalls.view state .right := by
  simpa only [List.take_length] using every_prefix_bank state P256InternalMulProgram.program.length

theorem literal_call_retains_right (state : WordRegisterControl.State) :
    P256PointCalls.view (WordRegisterControl.run radix (P256PointCalls.literal .multiply) state).core .right =
      P256PointCalls.view state.core .right := by
  rw [P256PointCalls.literal, WordRegisterControl.core_projection]
  exact complete_bank state.core

theorem complete_call_contract (state : WordRegisterControl.State)
    (within : WordRegisterBounds.Bounded radix state.core) :
    (bounded (P256PointCalls.view (WordRegisterControl.run radix (P256PointCalls.literal .multiply) state).core .left) ∧
      pack (P256PointCalls.view (WordRegisterControl.run radix (P256PointCalls.literal .multiply) state).core .left) =
        P256RawPointOps.multiply (pack (P256PointCalls.view state.core .left)) (pack (P256PointCalls.view state.core .right))) ∧
    P256PointCalls.view (WordRegisterControl.run radix (P256PointCalls.literal .multiply) state).core .right =
      P256PointCalls.view state.core .right :=
  ⟨P256PointCalls.complete_contract .multiply state within, literal_call_retains_right state⟩

end Cryptopals.P256MulRegisterFrame
