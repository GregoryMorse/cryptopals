import P256StandaloneNegProgram
import P256WindowWords
import WordRegisterSubtract
import WordRegisterViews

set_option autoImplicit false
set_option maxRecDepth 8192
set_option maxHeartbeats 1000000

/-! The standalone program has a single wrapping p-y chain. It does not
reuse the separately proved corrected mixed-input negation. -/
namespace Cryptopals.P256StandaloneNegRaw

open P256CarryLimb WordRegisterViews

def memoryWords (memory : Nat → Nat) : Words := ⟨memory 0, memory 1, memory 2, memory 3⟩

def wrapped (input : Nat) : Nat :=
  if input ≤ P256CarryFault.prime then P256CarryFault.prime - input
  else P256CarryFault.limbModulus + P256CarryFault.prime - input

def value (input sign : Nat) : Nat := if sign % radix = 0 then input else wrapped input

theorem subtraction_exact (state : WordRegisterMachine.State) :
    let next := WordRegisterMachine.run radix P256StandaloneNegProgram.subtraction state
    words4 next 4 5 6 7 = (subChain (words4 state 4 5 6 7) (words4 state 9 13 3 11)).1 ∧
      words4 next 9 13 3 11 = words4 state 9 13 3 11 ∧ next.registers 10 = state.registers 10 := by
  simp only [P256StandaloneNegProgram.subtraction, WordRegisterMachine.run,
    WordRegisterSubtract.sub_instruction, WordRegisterSubtract.sbb_instruction,
    WordRegisterMachine.read, WordRegisterMachine.writeFlag, Function.update_apply]
  simp [words4, subChain]

theorem selection_exact (state : WordRegisterControl.State) :
    words4 (WordRegisterControl.run radix P256StandaloneNegProgram.selection state).core 4 5 6 7 =
      if state.core.registers 10 = 0 then words4 state.core 9 13 3 11 else words4 state.core 4 5 6 7 := by
  by_cases sign : state.core.registers 10 = 0 <;>
    simp [P256StandaloneNegProgram.selection, WordRegisterControl.run, WordRegisterControl.execute,
      WordRegisterMachine.read, WordRegisterMachine.put, words4, sign]

theorem arithmetic_exact (state : WordRegisterControl.State) :
    words4 (WordRegisterControl.run radix P256StandaloneNegProgram.arithmetic state).core 4 5 6 7 =
      if state.core.registers 10 = 0 then words4 state.core 9 13 3 11 else
        (subChain (words4 state.core 4 5 6 7) (words4 state.core 9 13 3 11)).1 := by
  rw [P256StandaloneNegProgram.arithmetic_exact, WordRegisterControl.run_append, selection_exact]
  rw [WordRegisterControl.core_projection]
  rw [(subtraction_exact state.core).1, (subtraction_exact state.core).2.1, (subtraction_exact state.core).2.2]

theorem header_exact (sign : Nat) (state : P256StandaloneNegMachine.State) :
    let next := P256StandaloneNegMachine.run sign P256StandaloneNegProgram.header state
    words4 next.arithmetic.core 4 5 6 7 = primeWords ∧
      words4 next.arithmetic.core 9 13 3 11 = memoryWords state.memory ∧
      next.arithmetic.core.registers 10 = sign % radix ∧ next.memory = state.memory := by
  simp [P256StandaloneNegProgram.header, P256StandaloneNegMachine.run, P256StandaloneNegMachine.execute,
    WordRegisterControl.execute, WordRegisterMachine.execute, WordRegisterMachine.read,
    WordRegisterMachine.put, words4, memoryWords, primeWords, radix]

theorem footer_exact (sign : Nat) (state : P256StandaloneNegMachine.State) :
    memoryWords (P256StandaloneNegMachine.run sign P256StandaloneNegProgram.footer state).memory =
      words4 state.arithmetic.core 4 5 6 7 := by
  simp [P256StandaloneNegProgram.footer, P256StandaloneNegMachine.run, P256StandaloneNegMachine.execute,
    memoryWords, words4]

theorem footer_outside (sign : Nat) (state : P256StandaloneNegMachine.State) (address : Nat) (outside : 4 ≤ address) :
    (P256StandaloneNegMachine.run sign P256StandaloneNegProgram.footer state).memory address = state.memory address := by
  simp only [P256StandaloneNegProgram.footer, P256StandaloneNegMachine.run, P256StandaloneNegMachine.execute,
    Function.update_of_ne (by omega : address ≠ 3), Function.update_of_ne (by omega : address ≠ 2),
    Function.update_of_ne (by omega : address ≠ 1), Function.update_of_ne (by omega : address ≠ 0)]

theorem wrapped_chain (input : Words) (within : bounded input) : pack (subChain primeWords input).1 = wrapped (pack input) := by
  have result := subChain_correct primeWords input primeWords_bounded within
  have outputBound := pack_lt_radix_four (subChain primeWords input).1 result.2.1
  rw [primeWords_pack, radix_four] at result
  rw [radix_four] at outputBound
  have bit := result.2.2
  have equation := result.1
  unfold wrapped
  split_ifs with ordered
  · have borrowZero : (subChain primeWords input).2 = 0 := by
      by_contra nonzero
      have borrowOne : (subChain primeWords input).2 = 1 := by omega
      rw [borrowOne, mul_one] at equation
      omega
    rw [borrowZero, mul_zero, Nat.add_zero] at equation
    omega
  · have borrowOne : (subChain primeWords input).2 = 1 := by
      by_contra different
      have borrowZero : (subChain primeWords input).2 = 0 := by omega
      rw [borrowZero, mul_zero, Nat.add_zero] at equation
      omega
    rw [borrowOne, mul_one] at equation
    omega

theorem complete_program (sign : Nat) (state : P256StandaloneNegMachine.State)
    (within : bounded (memoryWords state.memory)) :
    pack (memoryWords (P256StandaloneNegMachine.run sign P256StandaloneNegProgram.program state).memory) =
      value (pack (memoryWords state.memory)) sign := by
  rw [P256StandaloneNegProgram.partitions_exact, P256StandaloneNegMachine.run_append,
    P256StandaloneNegMachine.run_append, footer_exact, P256StandaloneNegMachine.arithmetic_projection,
    arithmetic_exact]
  obtain ⟨constants, input, condition, _⟩ := header_exact sign state
  rw [constants, input, condition]
  unfold value
  split_ifs
  · rfl
  · exact wrapped_chain _ within

def initial (input : Words) : P256StandaloneNegMachine.State :=
  ⟨⟨⟨fun _ => 0, 0⟩, false⟩, P256WindowWords.wordAt input⟩

def negate (input : Words) (sign : Nat) : Words :=
  memoryWords (P256StandaloneNegMachine.run sign P256StandaloneNegProgram.program (initial input)).memory

theorem initial_bound (input : Words) (within : bounded input) : P256StandaloneNegMachine.Bounded (initial input) :=
  ⟨⟨fun _ => (by decide : 0 < radix), (by decide : (0 : Nat) ≤ 1)⟩, P256WindowWords.at_bound input within⟩

theorem input_words (input : Words) : memoryWords (initial input).memory = input := rfl

theorem memory_bound (state : P256StandaloneNegMachine.State) (within : P256StandaloneNegMachine.Bounded state) :
    bounded (memoryWords state.memory) := ⟨within.2 0, within.2 1, within.2 2, within.2 3⟩

theorem contract (input : Words) (sign : Nat) (within : bounded input) :
    bounded (negate input sign) ∧ pack (negate input sign) = value (pack input) sign := by
  have bound := P256StandaloneNegMachine.run_bound sign (initial input) P256StandaloneNegProgram.program
    (initial_bound input within) P256StandaloneNegProgram.operands_checked
  refine ⟨memory_bound _ bound, ?_⟩
  simpa only [negate, input_words] using complete_program sign (initial input) ((input_words input).symm ▸ within)

theorem zero_representation : value 0 1 = P256CarryFault.prime := by decide

end Cryptopals.P256StandaloneNegRaw
