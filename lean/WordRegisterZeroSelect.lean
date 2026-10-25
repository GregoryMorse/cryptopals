import WordRegisterSelectReuse
import P256MontgomeryDecode

set_option autoImplicit false

/-! The decoder selects using the low-word borrow, without a fifth SBB.
For bounded words this equals the already proved zero-high-word selector. -/
namespace Cryptopals.WordRegisterZeroSelect

open WordRegisterMachine WordRegisterViews WordRegisterSubtract P256CarryLimb

def code : List Instruction :=
  [.mov (.reg 6) 2, .mov (.reg 7) 3, .mov (.reg 8) 4, .mov (.reg 9) 5,
    .sub (.imm (radix - 1)) 6, .sbb (.imm (2 ^ 32 - 1)) 7, .sbb (.imm 0) 8,
    .sbb (.imm P256MontgomeryFold.constant) 9,
    .cmov (.reg 2) 6, .cmov (.reg 3) 7, .cmov (.reg 4) 8, .cmov (.reg 5) 9]

def choose (input : Words) : Words :=
  if (subChain input primeWords).2 = 1 then input else (subChain input primeWords).1

theorem source_exact (state : State) : words4 (run radix code state) 6 7 8 9 = choose (words4 state 6 7 8 9) := by
  simp only [code, run, sub_instruction, sbb_instruction, cmov_instruction, mov_instruction,
    WordRegisterMachine.read, put, writeFlag, Function.update_apply]
  simp [words4, choose, subChain, primeWords, P256MontgomeryFold.constant, P256MontgomeryFold.half]
  exact words_ite ((subChain (words4 state 6 7 8 9) primeWords).2 = 1)
    (words4 state 6 7 8 9) (subChain (words4 state 6 7 8 9) primeWords).1

theorem choose_eq (input : Words) (within : bounded input) : choose input = P256MontgomeryFinish.select input 0 := by
  have bit := (subChain_correct input primeWords within primeWords_bounded).2.2
  rcases Nat.le_one_iff_eq_zero_or_eq_one.1 bit with zero | one
  · simp only [choose, P256MontgomeryFinish.select, zero, subStep]
    simp
  · simp only [choose, P256MontgomeryFinish.select, one, subStep]
    simp

theorem renamed_select (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1) (state : State) :
    words4 (run radix (code.map (WordRegisterRenaming.instruction mapping)) state)
      (mapping 6) (mapping 7) (mapping 8) (mapping 9) =
      choose (words4 state (mapping 6) (mapping 7) (mapping 8) (mapping 9)) := by
  have transferred := four_run_transfer radix mapping low high state code 6 7 8 9
  have law := source_exact (WordRegisterRenaming.project mapping state)
  exact transferred.trans (law.trans (congrArg choose (four_rename mapping state 6 7 8 9)))

end Cryptopals.WordRegisterZeroSelect
