import P256MontgomeryFold
import WordRegisterMachine

set_option autoImplicit false

/-! Factored literal reduction gadgets: prepare the two split products,
then four ADD/ADC steps. Factoring keeps the kernel proof under 2 GiB. -/
namespace Cryptopals.WordRegisterFold

open WordRegisterMachine P256CarryLimb

def words (state : State) (i0 i1 i2 i3 : Nat) : Words :=
  ⟨state.registers i0, state.registers i1, state.registers i2, state.registers i3⟩

def prepareCode (index : Nat) : List Instruction :=
  [.mov (.reg index) 0, .mov (.reg index) 14, .shl 32 index,
    .mul (.imm P256MontgomeryFold.constant), .shr 32 14]

def prepareModel (state : State) (index : Nat) : State :=
  let digit := state.registers index
  { registers := Function.update (Function.update (Function.update (Function.update state.registers
      0 (digit * P256MontgomeryFold.constant % radix)) 1 (digit * P256MontgomeryFold.constant / radix))
      index (digit * P256MontgomeryFold.half % radix)) 14 (digit / P256MontgomeryFold.half),
    carry := digit / 2 ^ 31 % 2 }

theorem prepare_exact (state : State) (index : Nat) (slot : index ∈ [2, 3, 4, 5]) :
    run radix (prepareCode index) state = prepareModel state index := by
  simp only [List.mem_cons, List.not_mem_nil, or_false] at slot
  rcases slot with slot | slot | slot | slot
  all_goals apply state_ext
  all_goals try { funext register; by_cases a : register = 0 <;> by_cases b : register = 1 <;>
      by_cases c : register = index <;> by_cases d : register = 14 <;>
      simp_all [prepareCode, prepareModel, run, execute, WordRegisterMachine.read, put, writeFlag,
        P256MontgomeryFold.half] }
  all_goals simp [prepareCode, prepareModel, run, execute, WordRegisterMachine.read, put, writeFlag, slot]

def addCode (index a b c : Nat) : List Instruction :=
  [.add (.reg index) a, .adc (.reg 14) b, .adc (.reg 0) c, .adc (.imm 0) 1, .mov (.reg 1) index]

def added (state : State) (index a b c : Nat) : Words × Nat :=
  addChain (words state a b c 1) ⟨state.registers index, state.registers 14, state.registers 0, 0⟩

theorem add_exact (state : State) (index a b c : Nat) (separate : [index, a, b, c, 0, 1, 14].Nodup) :
    let next := run radix (addCode index a b c) state
    (words next a b c index, next.carry) = added state index a b c := by
  simp only [List.nodup_cons, List.mem_cons, List.not_mem_nil, not_or,
    List.nodup_nil, and_true] at separate
  simp_all [addCode, added, run, execute, WordRegisterMachine.read, WordRegisterMachine.add,
    put, writeFlag, words, addChain, addStep, eq_comm]

end Cryptopals.WordRegisterFold
