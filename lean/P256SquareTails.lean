import P256InternalSquareProgram
import P256PublicSquareProgram
import P256SquareRenamings
import WordRegisterSelectReuse

set_option autoImplicit false

/-! Complete square selectors in both layouts. The internal copy direction
differs from multiplication, while the public adder uses a previously
cleared carry register. Both choices are proved from their actual state. -/
namespace Cryptopals.P256SquareTails

open WordRegisterMachine WordRegisterViews P256CarryLimb

def internalAdd : List Instruction := P256InternalMulTail.addCode.map
  (WordRegisterRenaming.instruction P256SquareRenamings.internalAdd)

def internalCopy : List Instruction :=
  [.mov (.reg 10) 6, .mov (.reg 11) 7, .mov (.reg 12) 8, .mov (.reg 13) 9]

def internalSelect : List Instruction := WordRegisterSelectReuse.suffixCode.map
  (WordRegisterRenaming.instruction P256SquareRenamings.internalSelect)

def publicAdd : List Instruction := WordRegisterSelectReuse.addSuffix.map
  (WordRegisterRenaming.instruction P256SquareRenamings.publicAdd)

def publicSelect : List Instruction := P256InternalMulTail.selectCode.map
  (WordRegisterRenaming.instruction P256SquareRenamings.publicSelect)

set_option maxRecDepth 4096 in
theorem internal_partition : P256InternalSquareProgram.finish = internalAdd ++ internalCopy ++ internalSelect := by rfl

set_option maxRecDepth 4096 in
theorem public_partition : P256PublicSquareProgram.finish = publicAdd ++ publicSelect := by rfl

theorem copied_words (state : State) :
    words4 (run radix internalCopy state) 6 7 8 9 = words4 state 10 11 12 13 ∧
      words4 (run radix internalCopy state) 10 11 12 13 = words4 state 10 11 12 13 ∧
      (run radix internalCopy state).registers 14 = state.registers 14 := by
  simp [internalCopy, run, execute, WordRegisterMachine.read, put, words4]

theorem internal_finish (state : State) (zero : state.carry = 0)
    (lowBound : bounded (words4 state 2 3 4 5)) (highBound : bounded (words4 state 10 11 12 13)) :
    words4 (run radix P256InternalSquareProgram.finish state) 6 7 8 9 =
      P256MontgomeryFinish.finish (words4 state 2 3 4 5) (words4 state 10 11 12 13) := by
  let added := run radix internalAdd state
  let copied := run radix internalCopy added
  have addition := WordRegisterSelectReuse.renamed_add P256SquareRenamings.internalAdd (by rfl) (by rfl) state zero
  change words4 added 10 11 12 13 = (addChain (words4 state 10 11 12 13) (words4 state 2 3 4 5)).1 ∧
    added.registers 14 = (addChain (words4 state 10 11 12 13) (words4 state 2 3 4 5)).2 % radix at addition
  have copies := copied_words added
  change words4 copied 6 7 8 9 = words4 added 10 11 12 13 ∧
    words4 copied 10 11 12 13 = words4 added 10 11 12 13 ∧ copied.registers 14 = added.registers 14 at copies
  have saved : words4 copied 10 11 12 13 = words4 copied 6 7 8 9 := copies.2.1.trans copies.1.symm
  have selected := WordRegisterSelectReuse.renamed_suffix P256SquareRenamings.internalSelect (by rfl) (by rfl) copied saved
  change words4 (run radix internalSelect copied) 6 7 8 9 =
    P256MontgomeryFinish.select (words4 copied 6 7 8 9) (copied.registers 14) at selected
  have bounds := addChain_correct (words4 state 10 11 12 13) (words4 state 2 3 4 5) highBound lowBound
  have carryBound : (addChain (words4 state 10 11 12 13) (words4 state 2 3 4 5)).2 < radix :=
    lt_of_le_of_lt bounds.2.2 (by decide : 1 < radix)
  rw [copies.1, copies.2.2, addition.1, addition.2, Nat.mod_eq_of_lt carryBound] at selected
  rw [internal_partition, run_append, run_append]
  exact selected

theorem public_finish (state : State) (zero : state.carry = 0) (top : state.registers 10 = 0)
    (lowBound : bounded (words4 state 4 5 6 7)) (highBound : bounded (words4 state 8 9 3 13)) :
    words4 (run radix P256PublicSquareProgram.finish state) 4 5 6 7 =
      P256MontgomeryFinish.finish (words4 state 4 5 6 7) (words4 state 8 9 3 13) := by
  let added := run radix publicAdd state
  have addition := WordRegisterSelectReuse.renamed_add_suffix P256SquareRenamings.publicAdd (by rfl) (by rfl) state zero top
  change words4 added 4 5 6 7 = (addChain (words4 state 4 5 6 7) (words4 state 8 9 3 13)).1 ∧
    added.registers 10 = (addChain (words4 state 4 5 6 7) (words4 state 8 9 3 13)).2 % radix at addition
  have selected := WordRegisterSelectReuse.renamed_select P256SquareRenamings.publicSelect (by rfl) (by rfl) added
  change words4 (run radix publicSelect added) 4 5 6 7 =
    P256MontgomeryFinish.select (words4 added 4 5 6 7) (added.registers 10) at selected
  have bounds := addChain_correct (words4 state 4 5 6 7) (words4 state 8 9 3 13) lowBound highBound
  have carryBound : (addChain (words4 state 4 5 6 7) (words4 state 8 9 3 13)).2 < radix :=
    lt_of_le_of_lt bounds.2.2 (by decide : 1 < radix)
  rw [addition.1, addition.2, Nat.mod_eq_of_lt carryBound] at selected
  have result : words4 (run radix publicSelect added) 4 5 6 7 =
      P256MontgomeryFinish.finish (words4 state 8 9 3 13) (words4 state 4 5 6 7) := selected
  rw [public_partition, run_append]
  exact result.trans (WordRegisterSelectReuse.finish_comm (words4 state 8 9 3 13) (words4 state 4 5 6 7))

end Cryptopals.P256SquareTails
