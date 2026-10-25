import P256SubProgram
import P256RawSubtractionWords
import WordRegisterViews
import WordRegisterSubtract

set_option autoImplicit false

/-! The complete 19-instruction raw subtraction, with the actual latched
zero flag rather than an assumed borrow test. -/
namespace Cryptopals.P256SubLimb

open P256CarryLimb WordRegisterViews WordRegisterSubtract
open WordRegisterControl

theorem clear_instruction (state : WordRegisterMachine.State) (destination : Nat) :
    WordRegisterMachine.execute radix state (.clear destination) = WordRegisterMachine.writeFlag state destination 0 0 := rfl

theorem borrow_word (borrow : Nat) (bit : borrow ≤ 1) :
    (subStep 0 0 borrow).1 = if borrow = 1 then radix - 1 else 0 := by
  rcases Nat.le_one_iff_eq_zero_or_eq_one.1 bit with zero | one
  · simp [zero, subStep]
  · simp [one, subStep]

theorem sub_prefix (state : WordRegisterMachine.State) :
    let next := WordRegisterMachine.run radix P256SubProgram.subPrefix state
    let difference := subChain (words4 state 6 7 8 9) (words4 state 10 11 12 13)
    words4 next 6 7 8 9 = difference.1 ∧ next.registers 0 = (subStep 0 0 difference.2).1 ∧
      words4 next 2 3 4 5 = difference.1 := by
  simp only [P256SubProgram.subPrefix, WordRegisterMachine.run, sub_instruction, sbb_instruction,
    mov_instruction, clear_instruction, WordRegisterMachine.read,
    WordRegisterMachine.put, WordRegisterMachine.writeFlag, Function.update_apply]
  simp [words4, subChain]

theorem add_prefix (state : WordRegisterMachine.State) :
    let next := WordRegisterMachine.run radix P256SubProgram.addPrefix state
    let corrected := addChain (words4 state 6 7 8 9) primeWords
    words4 next 6 7 8 9 = corrected.1 ∧ next.registers 0 = (state.registers 0 + corrected.2) % radix ∧
      words4 next 2 3 4 5 = words4 state 2 3 4 5 := by
  simp [P256SubProgram.addPrefix, WordRegisterMachine.run, WordRegisterMachine.execute,
    WordRegisterMachine.add, WordRegisterMachine.read, WordRegisterMachine.writeFlag,
    words4, addChain, addStep, primeWords, radix]

theorem correction_zero (state : State) :
    (run radix (P256SubProgram.addPrefix.map Instruction.core) state).zero =
      decide ((WordRegisterMachine.run radix P256SubProgram.addPrefix state.core).registers 0 = 0) := by
  rfl

theorem selection_exact (state : State) :
    words4 (run radix P256SubProgram.selection state).core 6 7 8 9 =
      if state.zero then words4 state.core 6 7 8 9 else words4 state.core 2 3 4 5 := by
  cases flag : state.zero <;>
    simp [P256SubProgram.selection, run, execute, flag, WordRegisterMachine.read,
      WordRegisterMachine.put, words4]

def computed (left right : Words) : Nat :=
  let difference := subChain left right
  let correction := addChain difference.1 primeWords
  if selector difference.2 correction.2 = 0 then pack correction.1 else pack difference.1

theorem source_computed (state : State) (leftBound : bounded (words4 state.core 6 7 8 9))
    (rightBound : bounded (words4 state.core 10 11 12 13)) :
    pack (words4 (run radix P256SubProgram.program state).core 6 7 8 9) =
      computed (words4 state.core 6 7 8 9) (words4 state.core 10 11 12 13) := by
  let first := run radix (P256SubProgram.subPrefix.map Instruction.core) state
  let second := run radix (P256SubProgram.addPrefix.map Instruction.core) first
  let difference := subChain (words4 state.core 6 7 8 9) (words4 state.core 10 11 12 13)
  let correction := addChain difference.1 primeWords
  have firstCore : first.core = WordRegisterMachine.run radix P256SubProgram.subPrefix state.core :=
    core_projection _ _ _
  have secondCore : second.core = WordRegisterMachine.run radix P256SubProgram.addPrefix first.core :=
    core_projection _ _ _
  have subtraction := sub_prefix state.core
  have addition := add_prefix first.core
  have bounds := subChain_correct (words4 state.core 6 7 8 9) (words4 state.core 10 11 12 13) leftBound rightBound
  have firstWords : words4 first.core 6 7 8 9 = difference.1 := by rw [firstCore]; exact subtraction.1
  have saved : words4 first.core 2 3 4 5 = difference.1 := by rw [firstCore]; exact subtraction.2.2
  have firstTop : first.core.registers 0 = if difference.2 = 1 then radix - 1 else 0 := by
    rw [firstCore, subtraction.2.1]
    exact borrow_word _ bounds.2.2
  have output : words4 second.core 6 7 8 9 = correction.1 := by rw [secondCore, addition.1, firstWords]
  have savedSecond : words4 second.core 2 3 4 5 = difference.1 := by rw [secondCore, addition.2.2, saved]
  have top : second.core.registers 0 = selector difference.2 correction.2 := by
    rw [secondCore, addition.2.1, firstTop, firstWords]
    rfl
  have zero : second.zero = decide (selector difference.2 correction.2 = 0) := by
    rw [correction_zero, ← secondCore, top]
  rw [P256SubProgram.partitions_exact, run_append, run_append, selection_exact]
  change pack (if second.zero then words4 second.core 6 7 8 9 else words4 second.core 2 3 4 5) = _
  rw [zero, output, savedSecond]
  unfold computed
  simp only [Bool.decide_iff]
  split_ifs <;> rfl

theorem computed_assembly (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    computed left right = P256CarryFault.assemblySub (pack left) (pack right) := by
  have leftRound := LimbSourceLayout.unpack_pack left leftBound
  have rightRound := LimbSourceLayout.unpack_pack right rightBound
  have raw := P256RawSubtractionWords.limb_eq_assembly (pack left) (pack right)
    (by rw [← radix_four]; exact pack_lt_radix_four left leftBound)
    (by rw [← radix_four]; exact pack_lt_radix_four right rightBound)
  simpa only [limbOutput, leftRound, rightRound, computed] using raw

theorem source_contract (state : State) (leftBound : bounded (words4 state.core 6 7 8 9))
    (rightBound : bounded (words4 state.core 10 11 12 13)) :
    pack (words4 (run radix P256SubProgram.program state).core 6 7 8 9) =
      P256RawSubtraction.rawValue (pack (words4 state.core 6 7 8 9)) (pack (words4 state.core 10 11 12 13)) := by
  rw [source_computed state leftBound rightBound, computed_assembly _ _ leftBound rightBound]
  exact P256RawSubtraction.assembly_exact _ _
    (by rw [← radix_four]; exact pack_lt_radix_four _ leftBound)
    (by rw [← radix_four]; exact pack_lt_radix_four _ rightBound)

theorem operands_checked : codeCheck radix P256SubProgram.program = true := by rfl

theorem every_prefix (state : State) (within : WordRegisterBounds.Bounded radix state.core) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256SubProgram.program.take count) state).core :=
  prefix_bound radix P256SubProgram.program state count (by decide) (by decide) within operands_checked

end Cryptopals.P256SubLimb
