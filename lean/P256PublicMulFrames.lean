import P256PublicMulProgram
import WordRegisterViews

set_option autoImplicit false

/-! Product/reduction stages only write physical registers. Both complete
virtual input banks therefore survive every stage, independently of values. -/
namespace Cryptopals.P256PublicMulFrames

open WordRegisterMachine WordRegisterViews P256CarryLimb

def stage0 : List Instruction := P256PublicMulProgram.row0 ++ P256PublicMulProgram.fold0
def stage1 : List Instruction := P256PublicMulProgram.row1 ++ P256PublicMulProgram.fold1
def stage2 : List Instruction := P256PublicMulProgram.row2 ++ P256PublicMulProgram.fold2
def stage3 : List Instruction := P256PublicMulProgram.row3 ++ P256PublicMulProgram.fold3
def stages : List (List Instruction) := [stage0, stage1, stage2, stage3]

theorem stages_local : ∀ code ∈ stages, ∀ instruction ∈ code, ∀ index ∈ WordRegisterFrame.writes instruction, index < 15 := by
  simp [stages, stage0, stage1, stage2, stage3, P256PublicMulProgram.row0, P256PublicMulProgram.fold0,
    P256PublicMulProgram.row1, P256PublicMulProgram.fold1, P256PublicMulProgram.row2, P256PublicMulProgram.fold2,
    P256PublicMulProgram.row3, P256PublicMulProgram.fold3, WordRegisterFrame.writes]

theorem virtual_register (state : State) (code : List Instruction) (member : code ∈ stages) (index : Nat) (large : 15 ≤ index) :
    (run radix code state).registers index = state.registers index :=
  WordRegisterFrame.run_preserves radix state code index (by
    intro instruction present written
    have small := stages_local code member instruction present index written
    omega)

theorem input_frames (state : State) (code : List Instruction) (member : code ∈ stages) :
    words4 (run radix code state) 15 16 17 18 = words4 state 15 16 17 18 ∧
      words4 (run radix code state) 19 20 21 22 = words4 state 19 20 21 22 := by
  constructor
  · unfold words4
    congr 1
    · exact virtual_register state code member 15 (by decide)
    · exact virtual_register state code member 16 (by decide)
    · exact virtual_register state code member 17 (by decide)
    · exact virtual_register state code member 18 (by decide)
  · unfold words4
    congr 1
    · exact virtual_register state code member 19 (by decide)
    · exact virtual_register state code member 20 (by decide)
    · exact virtual_register state code member 21 (by decide)
    · exact virtual_register state code member 22 (by decide)

theorem right_registers (after before : State) (same : words4 after 19 20 21 22 = words4 before 19 20 21 22) :
    after.registers 19 = before.registers 19 ∧ after.registers 20 = before.registers 20 ∧
      after.registers 21 = before.registers 21 ∧ after.registers 22 = before.registers 22 :=
  ⟨congrArg Words.w0 same, congrArg Words.w1 same, congrArg Words.w2 same, congrArg Words.w3 same⟩

end Cryptopals.P256PublicMulFrames
