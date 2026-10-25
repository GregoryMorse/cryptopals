import P256SquareCrossPrograms
import WordRegisterDiagonal

set_option autoImplicit false

/-! Both literal four-diagonal schedules refine the same mathematical
assembly, including the public routine's saved highest product word. -/
namespace Cryptopals.P256SquareDiagonalPrograms

open WordRegisterMachine WordRegisterViews P256CarryLimb WordSquareDiagonal

def internalCode : List Instruction := P256InternalSquareProgram.diagonal0 ++ P256InternalSquareProgram.diagonal1 ++
  P256InternalSquareProgram.diagonal2 ++ P256InternalSquareProgram.diagonal3

def publicCode : List Instruction := P256PublicSquareProgram.diagonal0 ++ P256PublicSquareProgram.diagonal1 ++
  P256PublicSquareProgram.diagonal2 ++ P256PublicSquareProgram.diagonal3

def internalResult (state : State) : Result := ⟨words4 state 2 3 4 5, words4 state 10 11 12 13, state.carry⟩
def publicResult (state : State) : Result := ⟨words4 state 4 5 6 7, words4 state 8 9 3 13, state.carry⟩

theorem internal_cells : internalCode = WordRegisterDiagonal.firstCode 6 2 6 ++
    WordRegisterDiagonal.pairCode 7 6 3 4 ++ WordRegisterDiagonal.pairCode 8 6 5 10 ++
    WordRegisterDiagonal.lastCode 9 6 11 12 13 := by rfl

theorem public_cells : publicCode = WordRegisterDiagonal.firstCode 15 4 10 ++
    WordRegisterDiagonal.pairCode 16 10 5 6 ++ WordRegisterDiagonal.pairCode 17 10 7 8 ++
    WordRegisterDiagonal.lastCode 18 10 9 3 11 ++ [.mov (.reg 11) 13] := by rfl

theorem internal_assembly (state : State) : internalResult (run radix internalCode state) =
    assemble (words4 state 6 7 8 9) (words6 state 3 4 5 10 11 12) (state.registers 13) := by
  rw [internal_cells]
  simp (disch := decide) only [run_append, WordRegisterDiagonal.first_exact,
    WordRegisterDiagonal.pair_exact, WordRegisterDiagonal.last_exact]
  simp [internalResult, words4, words6, assemble, WordRegisterDiagonal.firstModel,
    WordRegisterDiagonal.pairModel, WordRegisterDiagonal.lastModel, WordMultiplyAccumulate.product]

theorem public_assembly (state : State) : publicResult (run radix publicCode state) =
    assemble (words4 state 15 16 17 18) (words6 state 5 6 7 8 9 3) (state.registers 11) := by
  rw [public_cells]
  simp (disch := decide) only [run_append, WordRegisterDiagonal.first_exact,
    WordRegisterDiagonal.pair_exact, WordRegisterDiagonal.last_exact]
  simp [publicResult, words4, words6, assemble, WordRegisterDiagonal.firstModel,
    WordRegisterDiagonal.pairModel, WordRegisterDiagonal.lastModel, WordMultiplyAccumulate.product,
    run, execute, WordRegisterMachine.read, put]

end Cryptopals.P256SquareDiagonalPrograms
