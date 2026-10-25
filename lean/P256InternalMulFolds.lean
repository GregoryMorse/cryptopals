import P256InternalMulProduct
import WordRegisterFold
import WordRegisterFrame

set_option autoImplicit false

/-! The four literal rotating low-half folds, including their actual
carry output. The MUL and SHR flags are overwritten by ADD before ADC. -/
namespace Cryptopals.P256InternalMulFolds

open WordRegisterMachine P256CarryLimb

def words (state : State) (i0 i1 i2 i3 : Nat) : Words :=
  ⟨state.registers i0, state.registers i1, state.registers i2, state.registers i3⟩

def sourceFold (input : Words) : Words × Nat :=
  let low := input.w0 * P256MontgomeryFold.half % radix
  let high := input.w0 / P256MontgomeryFold.half
  let multiplied := WordMultiplyAccumulate.product radix input.w0 P256MontgomeryFold.constant
  addChain ⟨input.w1, input.w2, input.w3, multiplied.2⟩ ⟨low, high, multiplied.1, 0⟩

theorem swap_last (a b c d e f g : Nat) :
    addChain ⟨a, b, c, d⟩ ⟨e, f, g, 0⟩ = addChain ⟨a, b, c, 0⟩ ⟨e, f, g, d⟩ := by
  simp only [addChain, addStep, Nat.zero_add, Nat.add_zero]

theorem fold_normal_form (input : Words) : sourceFold input = P256MontgomeryFold.fold input := by
  dsimp only [sourceFold, WordMultiplyAccumulate.product]
  rw [swap_last]
  exact congrArg (fun high => addChain (P256MontgomeryFold.lower input)
    ⟨input.w0 * P256MontgomeryFold.half % radix, high,
      input.w0 * P256MontgomeryFold.constant % radix, input.w0 * P256MontgomeryFold.constant / radix⟩)
    (P256MontgomeryFold.split_shift input.w0).symm

def code (index a b c : Nat) : List Instruction :=
  WordRegisterFold.prepareCode index ++ WordRegisterFold.addCode index a b c

theorem prepared_add_normal (state : State) (index a b c : Nat) (separate : [index, a, b, c, 0, 1, 14].Nodup) :
    WordRegisterFold.added (WordRegisterFold.prepareModel state index) index a b c =
      sourceFold (words state index a b c) := by
  simp only [List.nodup_cons, List.mem_cons, List.not_mem_nil, not_or, List.nodup_nil, and_true] at separate
  simp_all [WordRegisterFold.added, WordRegisterFold.prepareModel, WordRegisterFold.words,
    words, sourceFold, WordMultiplyAccumulate.product, eq_comm]

theorem code_exact (state : State) (index a b c : Nat) (slot : index ∈ [2, 3, 4, 5])
    (separate : [index, a, b, c, 0, 1, 14].Nodup) :
    let next := run radix (code index a b c) state
    (words next a b c index, next.carry) = P256MontgomeryFold.fold (words state index a b c) := by
  dsimp only
  rw [code, run_append, WordRegisterFold.prepare_exact state index slot]
  exact (WordRegisterFold.add_exact (WordRegisterFold.prepareModel state index) index a b c separate).trans
    ((prepared_add_normal state index a b c separate).trans (fold_normal_form (words state index a b c)))

theorem high_frame (state : State) (instructions : List Instruction)
    (outside : ∀ instruction ∈ instructions, ∀ index ∈ [6, 7, 8, 9], index ∉ WordRegisterFrame.writes instruction) :
    words (run radix instructions state) 6 7 8 9 = words state 6 7 8 9 := by
  unfold words
  congr 1
  · exact WordRegisterFrame.run_preserves radix state instructions 6 (fun instruction member => outside instruction member 6 (by simp))
  · exact WordRegisterFrame.run_preserves radix state instructions 7 (fun instruction member => outside instruction member 7 (by simp))
  · exact WordRegisterFrame.run_preserves radix state instructions 8 (fun instruction member => outside instruction member 8 (by simp))
  · exact WordRegisterFrame.run_preserves radix state instructions 9 (fun instruction member => outside instruction member 9 (by simp))

theorem fold0_exact (state : State) :
    let next := run radix P256InternalMulProgram.fold0 state
    (words next 3 4 5 2, next.carry) = P256MontgomeryFold.fold (words state 2 3 4 5) ∧
      words next 6 7 8 9 = words state 6 7 8 9 := by
  have partition : P256InternalMulProgram.fold0 = code 2 3 4 5 := by rfl
  exact ⟨partition ▸ code_exact state 2 3 4 5 (by decide) (by decide),
    high_frame state P256InternalMulProgram.fold0 (by simp [P256InternalMulProgram.fold0, WordRegisterFrame.writes])⟩

theorem fold1_exact (state : State) :
    let next := run radix P256InternalMulProgram.fold1 state
    (words next 4 5 2 3, next.carry) = P256MontgomeryFold.fold (words state 3 4 5 2) ∧
      words next 6 7 8 9 = words state 6 7 8 9 := by
  have partition : P256InternalMulProgram.fold1 = code 3 4 5 2 := by rfl
  exact ⟨partition ▸ code_exact state 3 4 5 2 (by decide) (by decide),
    high_frame state P256InternalMulProgram.fold1 (by simp [P256InternalMulProgram.fold1, WordRegisterFrame.writes])⟩

theorem fold2_exact (state : State) :
    let next := run radix P256InternalMulProgram.fold2 state
    (words next 5 2 3 4, next.carry) = P256MontgomeryFold.fold (words state 4 5 2 3) ∧
      words next 6 7 8 9 = words state 6 7 8 9 := by
  have partition : P256InternalMulProgram.fold2 = code 4 5 2 3 := by rfl
  exact ⟨partition ▸ code_exact state 4 5 2 3 (by decide) (by decide),
    high_frame state P256InternalMulProgram.fold2 (by simp [P256InternalMulProgram.fold2, WordRegisterFrame.writes])⟩

theorem fold3_exact (state : State) :
    let next := run radix P256InternalMulProgram.fold3 state
    (words next 2 3 4 5, next.carry) = P256MontgomeryFold.fold (words state 5 2 3 4) ∧
      words next 6 7 8 9 = words state 6 7 8 9 := by
  have partition : P256InternalMulProgram.fold3 = code 5 2 3 4 := by rfl
  exact ⟨partition ▸ code_exact state 5 2 3 4 (by decide) (by decide),
    high_frame state P256InternalMulProgram.fold3 (by simp [P256InternalMulProgram.fold3, WordRegisterFrame.writes])⟩

end Cryptopals.P256InternalMulFolds
