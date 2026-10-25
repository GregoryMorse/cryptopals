import WordRegisterBounds

set_option autoImplicit false

/-! Pure word arithmetic with a latched zero flag. Core instructions retain
their already proved carry semantics. A multiply's undefined zero flag is
not assigned a mathematical meaning by source refinement. -/
namespace Cryptopals.WordRegisterControl

open WordRegisterMachine

structure State where
  core : WordRegisterMachine.State
  zero : Bool

inductive Instruction where
  | core : WordRegisterMachine.Instruction → Instruction
  | test : Operand → Nat → Instruction
  | cmovEq : Operand → Nat → Instruction
  | cmovNe : Operand → Nat → Instruction
  | bitand : Operand → Nat → Instruction
  | shrd1 : Operand → Nat → Instruction
  deriving DecidableEq

def zeroAfter (old : Bool) (next : WordRegisterMachine.State) : WordRegisterMachine.Instruction → Bool
  | .mov _ _ | .cmov _ _ | .mul _ => old
  | .add _ dst | .adc _ dst | .sub _ dst | .sbb _ dst |
    .shl _ dst | .shr _ dst | .clear dst => decide (next.registers dst = 0)

def execute (radix : Nat) (state : State) : Instruction → State
  | .core instruction =>
      let next := WordRegisterMachine.execute radix state.core instruction
      ⟨next, zeroAfter state.zero next instruction⟩
  | .test source destination =>
      ⟨{ state.core with carry := 0 }, decide ((read state.core source &&& state.core.registers destination) = 0)⟩
  | .cmovEq source destination =>
      if state.zero then ⟨put state.core destination (read state.core source), state.zero⟩ else state
  | .cmovNe source destination =>
      if state.zero then state else ⟨put state.core destination (read state.core source), state.zero⟩
  | .bitand source destination =>
      let value := state.core.registers destination &&& read state.core source
      ⟨writeFlag state.core destination value 0, decide (value = 0)⟩
  | .shrd1 source destination =>
      let value := state.core.registers destination / 2 + (read state.core source % 2) * (radix / 2)
      ⟨writeFlag state.core destination value (state.core.registers destination % 2), decide (value = 0)⟩

def run (radix : Nat) : List Instruction → State → State
  | [], state => state
  | instruction :: rest, state => run radix rest (execute radix state instruction)

def instructionCheck (radix : Nat) : Instruction → Bool
  | .core instruction => WordRegisterBounds.instructionCheck radix instruction
  | .test source _ | .cmovEq source _ | .cmovNe source _ |
    .bitand source _ | .shrd1 source _ => WordRegisterBounds.operandCheck radix source

def codeCheck (radix : Nat) (code : List Instruction) : Bool := code.all (instructionCheck radix)

theorem run_append (radix : Nat) (left right : List Instruction) (state : State) :
    run radix (left ++ right) state = run radix right (run radix left state) := by
  induction left generalizing state with
  | nil => rfl
  | cons first rest ih => exact ih (execute radix state first)

theorem core_projection (radix : Nat) (code : List WordRegisterMachine.Instruction) (state : State) :
    (run radix (code.map Instruction.core) state).core = WordRegisterMachine.run radix code state.core := by
  induction code generalizing state with
  | nil => rfl
  | cons first rest ih => simpa only [List.map_cons, run, execute, WordRegisterMachine.run] using ih (execute radix state (.core first))

theorem pair_bound (radix low high : Nat) (within : low < radix) (even : radix % 2 = 0) :
    low / 2 + (high % 2) * (radix / 2) < radix := by
  have lowDivision := Nat.mod_add_div low 2
  have radixDivision := Nat.mod_add_div radix 2
  have bit := Nat.mod_lt high (by decide : 0 < 2)
  rcases (show high % 2 = 0 ∨ high % 2 = 1 by omega) with zero | one
  · rw [zero, zero_mul, Nat.add_zero]
    omega
  · rw [one, one_mul]
    omega

theorem execute_bound (radix : Nat) (state : State) (instruction : Instruction)
    (positive : 0 < radix) (even : radix % 2 = 0) (within : WordRegisterBounds.Bounded radix state.core)
    (checked : instructionCheck radix instruction = true) :
    WordRegisterBounds.Bounded radix (execute radix state instruction).core := by
  cases instruction with
  | core instruction => exact WordRegisterBounds.execute_bound radix state.core instruction positive within checked
  | test source destination => exact ⟨within.1, by change (0 : Nat) ≤ 1; decide⟩
  | cmovEq source destination =>
      dsimp only [execute]
      split
      · exact WordRegisterBounds.put_bound radix state.core destination _ within (WordRegisterBounds.read_bound _ _ _ within checked)
      · exact within
  | cmovNe source destination =>
      dsimp only [execute]
      split
      · exact within
      · exact WordRegisterBounds.put_bound radix state.core destination _ within (WordRegisterBounds.read_bound _ _ _ within checked)
  | bitand source destination =>
      exact WordRegisterBounds.write_bound radix state.core destination _ 0 within
        (lt_of_le_of_lt Nat.and_le_left (within.1 destination)) (by decide)
  | shrd1 source destination =>
      exact WordRegisterBounds.write_bound radix state.core destination _ _ within
        (pair_bound _ _ _ (within.1 destination) even) (WordRegisterBounds.mod_bit _)

theorem run_bound (radix : Nat) (code : List Instruction) (state : State)
    (positive : 0 < radix) (even : radix % 2 = 0) (within : WordRegisterBounds.Bounded radix state.core)
    (checked : codeCheck radix code = true) : WordRegisterBounds.Bounded radix (run radix code state).core := by
  induction code generalizing state with
  | nil => exact within
  | cons first rest ih =>
      have checks := List.all_eq_true.1 checked
      exact ih (execute radix state first) (execute_bound radix state first positive even within (checks _ (by simp)))
        (List.all_eq_true.2 (fun next member => checks next (by simp [member])))

theorem prefix_bound (radix : Nat) (code : List Instruction) (state : State) (count : Nat)
    (positive : 0 < radix) (even : radix % 2 = 0) (within : WordRegisterBounds.Bounded radix state.core)
    (checked : codeCheck radix code = true) : WordRegisterBounds.Bounded radix (run radix (code.take count) state).core :=
  run_bound radix (code.take count) state positive even within
    (List.all_eq_true.2 (fun instruction member => List.all_eq_true.1 checked instruction (List.mem_of_mem_take member)))

end Cryptopals.WordRegisterControl
