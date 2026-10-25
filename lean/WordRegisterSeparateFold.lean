import WordRegisterFold
import P256InternalMulFolds
import WordRegisterViews

set_option autoImplicit false

/-! A low reduction fold with a distinct, previously cleared destination
for its fourth output word. No flag from MUL/SHR is consumed by ADC. -/
namespace Cryptopals.WordRegisterSeparateFold

open WordRegisterMachine WordRegisterViews P256CarryLimb

def addCode : List Instruction :=
  [.add (.reg 2) 3, .adc (.reg 14) 4, .adc (.reg 0) 5, .adc (.reg 1) 6]

def code : List Instruction := WordRegisterFold.prepareCode 2 ++ addCode

def added (state : State) : Words × Nat :=
  addChain (words4 state 3 4 5 6) ⟨state.registers 2, state.registers 14, state.registers 0, state.registers 1⟩

theorem add_exact (state : State) :
    (words4 (run radix addCode state) 3 4 5 6, (run radix addCode state).carry) = added state := by
  simp [addCode, added, run, execute, WordRegisterMachine.read, WordRegisterMachine.add,
    writeFlag, words4, addChain, addStep]

theorem prepared_normal (state : State) (zero : state.registers 6 = 0) :
    added (WordRegisterFold.prepareModel state 2) = P256InternalMulFolds.sourceFold (words4 state 2 3 4 5) := by
  simp [added, WordRegisterFold.prepareModel, P256InternalMulFolds.sourceFold,
    words4, WordMultiplyAccumulate.product, addChain, addStep, zero]

theorem exact_fold (state : State) (zero : state.registers 6 = 0) :
    (words4 (run radix code state) 3 4 5 6, (run radix code state).carry) =
      P256MontgomeryFold.fold (words4 state 2 3 4 5) := by
  rw [code, run_append, WordRegisterFold.prepare_exact state 2 (by decide), add_exact]
  exact (prepared_normal state zero).trans (P256InternalMulFolds.fold_normal_form (words4 state 2 3 4 5))

theorem renamed_fold (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State) (zero : state.registers (mapping 6) = 0) :
    let next := run radix (code.map (WordRegisterRenaming.instruction mapping)) state
    (words4 next (mapping 3) (mapping 4) (mapping 5) (mapping 6), next.carry) =
      P256MontgomeryFold.fold (words4 state (mapping 2) (mapping 3) (mapping 4) (mapping 5)) := by
  have transferred := pair_run_transfer radix mapping low high state code 3 4 5 6
  have law := exact_fold (WordRegisterRenaming.project mapping state) zero
  exact transferred.trans (law.trans (congrArg P256MontgomeryFold.fold (four_rename mapping state 2 3 4 5)))

end Cryptopals.WordRegisterSeparateFold
