import P256DecodeProgram
import P256PublicRenamings
import WordRegisterSeparateFold

set_option autoImplicit false

/-! Every literal decoder fold, with the actual zero-destination source
state and the three subsequent clears retained. -/
namespace Cryptopals.P256DecodeFolds

open WordRegisterMachine WordRegisterViews P256CarryLimb

theorem fold0_exact (state : State) (zero : state.registers 8 = 0) :
    (words4 (run radix P256DecodeProgram.fold0 state) 5 6 7 8,
      (run radix P256DecodeProgram.fold0 state).carry) = P256MontgomeryFold.fold (words4 state 4 5 6 7) := by
  have codeEq : P256DecodeProgram.fold0 = WordRegisterSeparateFold.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.decodeFold0) := by rfl
  rw [codeEq]
  exact WordRegisterSeparateFold.renamed_fold P256PublicRenamings.decodeFold0 (by rfl) (by rfl) state zero

theorem fold1_exact (state : State) (zero : state.registers 9 = 0) :
    (words4 (run radix P256DecodeProgram.fold1 state) 6 7 8 9,
      (run radix P256DecodeProgram.fold1 state).carry) = P256MontgomeryFold.fold (words4 state 5 6 7 8) := by
  have codeEq : P256DecodeProgram.fold1 = WordRegisterSeparateFold.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.decodeFold1) := by rfl
  rw [codeEq]
  exact WordRegisterSeparateFold.renamed_fold P256PublicRenamings.decodeFold1 (by rfl) (by rfl) state zero

theorem fold2_exact (state : State) (zero : state.registers 4 = 0) :
    (words4 (run radix P256DecodeProgram.fold2 state) 7 8 9 4,
      (run radix P256DecodeProgram.fold2 state).carry) = P256MontgomeryFold.fold (words4 state 6 7 8 9) := by
  have codeEq : P256DecodeProgram.fold2 = WordRegisterSeparateFold.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.decodeFold2) := by rfl
  rw [codeEq]
  exact WordRegisterSeparateFold.renamed_fold P256PublicRenamings.decodeFold2 (by rfl) (by rfl) state zero

theorem fold3_exact (state : State) (zero : state.registers 5 = 0) :
    (words4 (run radix P256DecodeProgram.fold3 state) 8 9 4 5,
      (run radix P256DecodeProgram.fold3 state).carry) = P256MontgomeryFold.fold (words4 state 7 8 9 4) := by
  have codeEq : P256DecodeProgram.fold3 = WordRegisterSeparateFold.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.decodeFold3) := by rfl
  rw [codeEq]
  exact WordRegisterSeparateFold.renamed_fold P256PublicRenamings.decodeFold3 (by rfl) (by rfl) state zero

theorem clear0_exact (state : State) :
    words4 (run radix P256DecodeProgram.clear0 state) 5 6 7 8 = words4 state 5 6 7 8 ∧
      (run radix P256DecodeProgram.clear0 state).registers 9 = 0 := ⟨rfl, rfl⟩

theorem clear1_exact (state : State) :
    words4 (run radix P256DecodeProgram.clear1 state) 6 7 8 9 = words4 state 6 7 8 9 ∧
      (run radix P256DecodeProgram.clear1 state).registers 4 = 0 := ⟨rfl, rfl⟩

theorem clear2_exact (state : State) :
    words4 (run radix P256DecodeProgram.clear2 state) 7 8 9 4 = words4 state 7 8 9 4 ∧
      (run radix P256DecodeProgram.clear2 state).registers 5 = 0 := ⟨rfl, rfl⟩

end Cryptopals.P256DecodeFolds
