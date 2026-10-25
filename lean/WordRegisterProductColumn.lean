import WordRegisterColumnLast

set_option autoImplicit false

/-! Canonical complete first/accumulated product-column instruction
schedules. Physical variants are obtained by register permutation. -/
namespace Cryptopals.WordRegisterProductColumn

open WordRegisterMachine WordRegisterViews P256CarryLimb WordSquareCrosses

def firstCode : List Instruction :=
  [.mov (.reg 15) 0, .mul (.reg 10), .mov (.reg 0) 4, .mov (.reg 1) 5] ++
    WordRegisterMac.shortCode 16 10 5 ++ [.mov (.reg 1) 6] ++
    WordRegisterMac.shortCode 17 10 6 ++ [.mov (.reg 1) 7] ++
    WordRegisterMac.shortCode 18 10 7 ++ [.mov (.reg 1) 8, .clear 9]

def prefixCode : List Instruction :=
  WordRegisterMac.shortCode 15 10 4 ++ [.mov (.reg 1) 11] ++
    WordRegisterMac.fullCode 16 10 5 11 ++ [.mov (.reg 1) 11] ++
    WordRegisterMac.fullCode 17 10 6 11 ++ [.mov (.reg 1) 11]

def code : List Instruction := prefixCode ++ WordRegisterColumnLast.code

theorem first_exact (state : State) :
    words6 (run radix firstCode state) 4 5 6 7 8 9 =
      WordProductColumn.firstColumn (words4 state 15 16 17 18) (state.registers 10) := by
  unfold firstCode
  simp (disch := decide) only [run_append, WordRegisterMac.short_exact]
  simp [words6, words4, WordProductColumn.firstColumn, WordRegisterMac.shortModel,
    run, execute, WordRegisterMachine.read, put, writeFlag, WordMultiplyAccumulate.product]

theorem first_carry (state : State) : (run radix firstCode state).carry = 0 := by
  unfold firstCode
  simp only [run_append]
  rfl

theorem prefix_top (state : State) : (run radix prefixCode state).registers 9 = state.registers 9 :=
  WordRegisterFrame.run_preserves radix state prefixCode 9 (by
    simp [prefixCode, WordRegisterMac.shortCode, WordRegisterMac.fullCode, WordRegisterFrame.writes])

theorem column_exact (state : State) (zero : state.registers 9 = 0) :
    (words6 (run radix code state) 4 5 6 7 8 9, (run radix code state).carry) =
      WordProductColumn.column (words4 state 15 16 17 18) (state.registers 10) (words6 state 4 5 6 7 8 9) := by
  rw [code, run_append, WordRegisterColumnLast.source_exact _ ((prefix_top state).trans zero)]
  unfold prefixCode
  simp (disch := decide) only [run_append, WordRegisterMac.short_exact, WordRegisterMac.full_exact]
  simp [WordRegisterColumnLast.model, WordRegisterColumnLast.tailModel, WordRegisterColumnLast.prepareModel,
    words6, words4, WordProductColumn.column, WordProductColumn.lastCell, WordRegisterMac.shortModel, WordRegisterMac.model,
    run, execute, WordRegisterMachine.read, put, addStep, WordMultiplyAccumulate.product]

end Cryptopals.WordRegisterProductColumn
