import WordRegisterControl
import P256CarryLimb

set_option autoImplicit false

/-! In-place four-word source memory and the actual latched condition.
Pointer setup uses a relative independent array, without a native ABI claim. -/
namespace Cryptopals.P256StandaloneNegMachine

open P256CarryLimb

inductive Instruction where
  | core : WordRegisterControl.Instruction → Instruction
  | condition : Nat → Instruction
  | load : Nat → Nat → Instruction
  | store : Nat → Nat → Instruction
  | pointer | ret
  deriving DecidableEq

structure State where
  arithmetic : WordRegisterControl.State
  memory : Nat → Nat

def execute (sign : Nat) (state : State) : Instruction → State
  | .core instruction => { state with arithmetic := WordRegisterControl.execute radix state.arithmetic instruction }
  | .condition destination => { state with arithmetic :=
      ⟨WordRegisterMachine.put state.arithmetic.core destination (sign % radix), state.arithmetic.zero⟩ }
  | .load offset destination => { state with arithmetic :=
      ⟨WordRegisterMachine.put state.arithmetic.core destination (state.memory offset), state.arithmetic.zero⟩ }
  | .store source offset => { state with memory := Function.update state.memory offset (state.arithmetic.core.registers source) }
  | .pointer | .ret => state

def run (sign : Nat) : List Instruction → State → State
  | [], state => state
  | instruction :: rest, state => run sign rest (execute sign state instruction)

def Bounded (state : State) : Prop :=
  WordRegisterBounds.Bounded radix state.arithmetic.core ∧ ∀ i, state.memory i < radix

def checked : Instruction → Bool
  | .core instruction => WordRegisterControl.instructionCheck radix instruction
  | _ => true

theorem execute_bound (sign : Nat) (state : State) (instruction : Instruction)
    (within : Bounded state) (valid : checked instruction = true) : Bounded (execute sign state instruction) := by
  cases instruction with
  | core instruction => exact ⟨WordRegisterControl.execute_bound radix _ instruction (by decide) (by decide) within.1 valid, within.2⟩
  | condition destination => exact ⟨WordRegisterBounds.put_bound radix _ destination _ within.1 (Nat.mod_lt _ (by decide)), within.2⟩
  | load offset destination => exact ⟨WordRegisterBounds.put_bound radix _ destination _ within.1 (within.2 offset), within.2⟩
  | store source offset =>
      refine ⟨within.1, ?_⟩
      intro i
      by_cases same : i = offset
      · subst i; simpa only [execute, Function.update_self] using within.1.1 source
      · simpa only [execute, Function.update_of_ne same] using within.2 i
  | pointer | ret => exact within

theorem run_bound (sign : Nat) (state : State) (code : List Instruction)
    (within : Bounded state) (valid : code.all checked = true) : Bounded (run sign code state) := by
  induction code generalizing state with
  | nil => exact within
  | cons first rest ih =>
      have checks := List.all_eq_true.1 valid
      exact ih (execute sign state first) (execute_bound sign state first within (checks _ (by simp)))
        (List.all_eq_true.2 (fun next member => checks next (by simp [member])))

theorem every_prefix (sign : Nat) (state : State) (code : List Instruction) (count : Nat)
    (within : Bounded state) (valid : code.all checked = true) : Bounded (run sign (code.take count) state) :=
  run_bound sign state _ within (List.all_eq_true.2 (fun instruction member =>
    List.all_eq_true.1 valid instruction (List.mem_of_mem_take member)))

theorem run_append (sign : Nat) (left right : List Instruction) (state : State) :
    run sign (left ++ right) state = run sign right (run sign left state) := by
  induction left generalizing state with
  | nil => rfl
  | cons first rest ih => exact ih (execute sign state first)

theorem arithmetic_projection (sign : Nat) (code : List WordRegisterControl.Instruction) (state : State) :
    (run sign (code.map Instruction.core) state).arithmetic = WordRegisterControl.run radix code state.arithmetic := by
  induction code generalizing state with
  | nil => rfl
  | cons first rest ih => simpa only [List.map_cons, run, execute, WordRegisterControl.run] using ih (execute sign state (.core first))

theorem arithmetic_memory (sign : Nat) (code : List WordRegisterControl.Instruction) (state : State) :
    (run sign (code.map Instruction.core) state).memory = state.memory := by
  induction code generalizing state with
  | nil => rfl
  | cons first rest ih => exact ih (execute sign state (.core first))

end Cryptopals.P256StandaloneNegMachine
