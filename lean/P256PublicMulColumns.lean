import P256PublicMulProgram
import P256PublicRenamings
import WordRegisterProductColumn
import WordRegisterSixTransfer

set_option autoImplicit false

/-! All four literal product columns. Each later column consumes the
previous six-word accumulator and the actual next right input word. -/
namespace Cryptopals.P256PublicMulColumns

open WordRegisterMachine WordRegisterViews P256CarryLimb

theorem renamed_column (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State) (zero : state.registers (mapping 9) = 0) :
    let next := run radix (WordRegisterProductColumn.code.map (WordRegisterRenaming.instruction mapping)) state
    (words6 next (mapping 4) (mapping 5) (mapping 6) (mapping 7) (mapping 8) (mapping 9), next.carry) =
      WordProductColumn.column (words4 state (mapping 15) (mapping 16) (mapping 17) (mapping 18))
        (state.registers (mapping 10)) (words6 state (mapping 4) (mapping 5) (mapping 6) (mapping 7) (mapping 8) (mapping 9)) := by
  have transferred := WordRegisterSixTransfer.pair_run_transfer radix mapping low high state WordRegisterProductColumn.code 4 5 6 7 8 9
  have law := WordRegisterProductColumn.column_exact (WordRegisterRenaming.project mapping state) zero
  have normalized : WordProductColumn.column (words4 (WordRegisterRenaming.project mapping state) 15 16 17 18)
      ((WordRegisterRenaming.project mapping state).registers 10) (words6 (WordRegisterRenaming.project mapping state) 4 5 6 7 8 9) =
      WordProductColumn.column (words4 state (mapping 15) (mapping 16) (mapping 17) (mapping 18))
        (state.registers (mapping 10)) (words6 state (mapping 4) (mapping 5) (mapping 6) (mapping 7) (mapping 8) (mapping 9)) := by
    rw [four_rename, six_rename]
    rfl
  exact transferred.trans (law.trans normalized)

theorem row0_exact (state : State) :
    (words6 (run radix P256PublicMulProgram.row0 state) 4 5 6 7 8 9,
      (run radix P256PublicMulProgram.row0 state).carry) =
      (WordProductColumn.firstColumn (words4 state 15 16 17 18) (state.registers 19), 0) := by
  have partition : P256PublicMulProgram.row0 = [.mov (.reg 19) 10] ++ WordRegisterProductColumn.firstCode := by rfl
  rw [partition, run_append]
  exact Prod.ext (WordRegisterProductColumn.first_exact (put state 10 (state.registers 19)))
    (WordRegisterProductColumn.first_carry (put state 10 (state.registers 19)))

theorem row1_exact (state : State) (zero : state.registers 4 = 0) :
    (words6 (run radix P256PublicMulProgram.row1 state) 5 6 7 8 9 4,
      (run radix P256PublicMulProgram.row1 state).carry) =
      WordProductColumn.column (words4 state 15 16 17 18) (state.registers 20) (words6 state 5 6 7 8 9 4) := by
  have partition : P256PublicMulProgram.row1 = [.mov (.reg 20) 10] ++ WordRegisterProductColumn.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.column1) := by rfl
  rw [partition, run_append]
  exact renamed_column P256PublicRenamings.column1 (by rfl) (by rfl) (put state 10 (state.registers 20)) zero

theorem row2_exact (state : State) (zero : state.registers 5 = 0) :
    (words6 (run radix P256PublicMulProgram.row2 state) 6 7 8 9 4 5,
      (run radix P256PublicMulProgram.row2 state).carry) =
      WordProductColumn.column (words4 state 15 16 17 18) (state.registers 21) (words6 state 6 7 8 9 4 5) := by
  have partition : P256PublicMulProgram.row2 = [.mov (.reg 21) 10] ++ WordRegisterProductColumn.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.column2) := by rfl
  rw [partition, run_append]
  exact renamed_column P256PublicRenamings.column2 (by rfl) (by rfl) (put state 10 (state.registers 21)) zero

theorem row3_exact (state : State) (zero : state.registers 6 = 0) :
    (words6 (run radix P256PublicMulProgram.row3 state) 7 8 9 4 5 6,
      (run radix P256PublicMulProgram.row3 state).carry) =
      WordProductColumn.column (words4 state 15 16 17 18) (state.registers 22) (words6 state 7 8 9 4 5 6) := by
  have partition : P256PublicMulProgram.row3 = [.mov (.reg 22) 10] ++ WordRegisterProductColumn.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.column3) := by rfl
  rw [partition, run_append]
  exact renamed_column P256PublicRenamings.column3 (by rfl) (by rfl) (put state 10 (state.registers 22)) zero

end Cryptopals.P256PublicMulColumns
