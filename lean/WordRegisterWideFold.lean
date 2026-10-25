import WordRegisterFold
import WordRegisterFiveViews
import P256WideMontgomeryFold

set_option autoImplicit false

/-! Exact preparation and five ADD/ADC instructions for a six-word input.
The fifth output is explicit, and the mathematical contract proves its
outgoing carry zero under the actual product-column bound. -/
namespace Cryptopals.WordRegisterWideFold

open WordRegisterMachine WordRegisterViews WordRegisterFiveViews WordFiveAddition P256CarryLimb

def addCode : List Instruction :=
  [.add (.reg 2) 3, .adc (.reg 14) 4, .adc (.reg 0) 5, .adc (.reg 1) 6, .adc (.imm 0) 7]
def code : List Instruction := WordRegisterFold.prepareCode 2 ++ addCode
def added (state : State) : Words5 × Nat :=
  add5 (words5 state 3 4 5 6 7) ⟨state.registers 2, state.registers 14, state.registers 0, state.registers 1, 0⟩

theorem add_exact (state : State) :
    (words5 (run radix addCode state) 3 4 5 6 7, (run radix addCode state).carry) = added state := by
  simp [addCode, added, run, execute, WordRegisterMachine.read, WordRegisterMachine.add, writeFlag, words5, add5, addStep]

theorem prepared_normal (state : State) :
    added (WordRegisterFold.prepareModel state 2) = P256WideMontgomeryFold.fold (words6 state 2 3 4 5 6 7) := by
  simp [added, WordRegisterFold.prepareModel, P256WideMontgomeryFold.fold, P256WideMontgomeryFold.lower,
    P256WideMontgomeryFold.correction, P256MontgomeryFold.correction, P256MontgomeryFold.split_shift, words5, words6]

theorem exact_fold (state : State) :
    (words5 (run radix code state) 3 4 5 6 7, (run radix code state).carry) =
      P256WideMontgomeryFold.fold (words6 state 2 3 4 5 6 7) := by
  rw [code, run_append, WordRegisterFold.prepare_exact state 2 (by decide), add_exact]
  exact prepared_normal state

theorem renamed_fold (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1) (state : State) :
    let next := run radix (code.map (WordRegisterRenaming.instruction mapping)) state
    (words5 next (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7), next.carry) =
      P256WideMontgomeryFold.fold (words6 state (mapping 2) (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7)) := by
  have transferred := WordRegisterFiveViews.pair_run_transfer radix mapping low high state code 3 4 5 6 7
  have law := exact_fold (WordRegisterRenaming.project mapping state)
  exact transferred.trans (law.trans (congrArg P256WideMontgomeryFold.fold (six_rename mapping state 2 3 4 5 6 7)))

theorem cleared_view (mapping : Equiv.Perm Nat) (state : State) :
    words6 (execute radix state (.clear (mapping 2))) (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7) (mapping 2) =
      P256WideMontgomeryFold.extend (words5 state (mapping 3) (mapping 4) (mapping 5) (mapping 6) (mapping 7)) := by
  simp [words6, words5, execute, writeFlag, P256WideMontgomeryFold.extend, mapping.injective.eq_iff]

end Cryptopals.WordRegisterWideFold
