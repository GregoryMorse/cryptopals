import P256InternalSquareProgram
import P256PublicSquareProgram
import WordRegisterViews

set_option autoImplicit false

/-! All six literal cross products, in both source layouts. Public word
loads use the explicit virtual input slots, which remain unchanged. -/
namespace Cryptopals.P256SquareCrossPrograms

open WordRegisterMachine WordRegisterViews P256CarryLimb WordSquareCrosses

def internalCode : List Instruction := P256InternalSquareProgram.cross0 ++ P256InternalSquareProgram.cross1 ++ P256InternalSquareProgram.cross2
def publicCode : List Instruction := P256PublicSquareProgram.cross0 ++ P256PublicSquareProgram.cross1 ++ P256PublicSquareProgram.cross2

theorem internal_cells : internalCode =
    [.mov (.reg 6) 0, .mul (.reg 7), .mov (.reg 0) 3, .mov (.reg 1) 4] ++
    WordRegisterMac.shortCode 6 8 4 ++ [.mov (.reg 1) 5] ++
    WordRegisterMac.shortCode 6 9 5 ++ [.mov (.reg 1) 10] ++
    WordRegisterMac.shortCode 7 8 5 ++ [.mov (.reg 1) 14] ++
    WordRegisterMac.fullCode 7 9 10 14 ++ [.mov (.reg 1) 11] ++
    WordRegisterMac.shortCode 8 9 11 ++ [.mov (.reg 1) 12] := by rfl

theorem public_cells : publicCode =
    [.mov (.reg 15) 10, .mov (.reg 16) 0, .mul (.reg 10), .mov (.reg 0) 5, .mov (.reg 1) 6] ++
    WordRegisterMac.shortCode 17 10 6 ++ [.mov (.reg 1) 7] ++
    WordRegisterMac.shortCode 18 10 7 ++ [.mov (.reg 1) 8, .mov (.reg 16) 10] ++
    WordRegisterMac.shortCode 17 10 7 ++ [.mov (.reg 1) 11] ++
    WordRegisterMac.fullCode 18 10 8 11 ++ [.mov (.reg 1) 9, .mov (.reg 17) 10] ++
    WordRegisterMac.shortCode 18 10 9 ++ [.mov (.reg 1) 3] := by rfl

theorem internal_crosses (state : State) :
    words6 (run radix internalCode state) 3 4 5 10 11 12 = cross (words4 state 6 7 8 9) := by
  rw [internal_cells]
  simp (disch := decide) only [run_append, WordRegisterMac.short_exact, WordRegisterMac.full_exact]
  simp [words6, words4, cross, WordRegisterMac.shortModel, WordRegisterMac.model,
    run, execute, WordRegisterMachine.read, put, WordMultiplyAccumulate.product]

theorem public_crosses (state : State) :
    words6 (run radix publicCode state) 5 6 7 8 9 3 = cross (words4 state 15 16 17 18) := by
  rw [public_cells]
  simp (disch := decide) only [run_append, WordRegisterMac.short_exact, WordRegisterMac.full_exact]
  simp [words6, words4, cross, WordRegisterMac.shortModel, WordRegisterMac.model,
    run, execute, WordRegisterMachine.read, put, WordMultiplyAccumulate.product,
    short_comm, mac_comm, Nat.mul_comm]

theorem internal_input_frame (state : State) :
    words4 (run radix internalCode state) 6 7 8 9 = words4 state 6 7 8 9 :=
  four_frame radix state internalCode 6 7 8 9 (by
    simp [internalCode, P256InternalSquareProgram.cross0, P256InternalSquareProgram.cross1,
      P256InternalSquareProgram.cross2, WordRegisterFrame.writes])

theorem public_input_frame (state : State) :
    words4 (run radix publicCode state) 15 16 17 18 = words4 state 15 16 17 18 :=
  four_frame radix state publicCode 15 16 17 18 (by
    simp [publicCode, P256PublicSquareProgram.cross0, P256PublicSquareProgram.cross1,
      P256PublicSquareProgram.cross2, WordRegisterFrame.writes])

end Cryptopals.P256SquareCrossPrograms
