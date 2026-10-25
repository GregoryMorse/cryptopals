import P256PointTransfers

set_option autoImplicit false

/-! Exact two-word MOVOU loads/stores in the full-add output tail. A vector
is a bounded 128-bit integer, not an assumed opaque coordinate copy. -/
namespace Cryptopals.P256VectorCopy

open P256CarryLimb

def pair (input : Words) (half : Nat) : Nat :=
  if half = 0 then input.w0 + radix * input.w1 else input.w2 + radix * input.w3

def writePair (old : Words) (half value : Nat) : Words :=
  if half = 0 then ⟨value % radix, value / radix, old.w2, old.w3⟩
  else ⟨old.w0, old.w1, value % radix, value / radix⟩

theorem pair_bounded (input : Words) (within : bounded input) (half : Nat) : pair input half < radix ^ 2 := by
  rcases within with ⟨h0, h1, h2, h3⟩
  unfold pair radix at *
  split_ifs <;> omega

theorem pair_low (low high : Nat) (within : low < radix) : (low + radix * high) % radix = low := by
  rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt within]

theorem pair_high (low high : Nat) (within : low < radix) : (low + radix * high) / radix = high := by
  rw [Nat.add_mul_div_left _ _ (by decide : 0 < radix), Nat.div_eq_of_lt within, Nat.zero_add]

theorem both_halves (old value : Words) (within : bounded value) :
    writePair (writePair old 0 (pair value 0)) 1 (pair value 1) = value := by
  change (⟨(value.w0 + radix * value.w1) % radix, (value.w0 + radix * value.w1) / radix,
    (value.w2 + radix * value.w3) % radix, (value.w2 + radix * value.w3) / radix⟩ : Words) = value
  rw [pair_low _ _ within.1, pair_high _ _ within.1, pair_low _ _ within.2.2.1, pair_high _ _ within.2.2.1]

theorem write_bounded (old : Words) (within : bounded old) (half value : Nat) (valueBound : value < radix ^ 2) :
    bounded (writePair old half value) := by
  have low := Nat.mod_lt value (by decide : 0 < radix)
  have high : value / radix < radix := by
    apply (Nat.div_lt_iff_lt_mul (by decide : 0 < radix)).2
    simpa only [pow_two] using valueBound
  unfold writePair
  split_ifs
  · exact ⟨low, high, within.2.2⟩
  · exact ⟨within.1, within.2.1, low, high⟩

inductive Instruction where
  | load : Nat → Nat → Nat → Instruction
  | store : Nat → Nat → Nat → Instruction
  deriving DecidableEq

structure State where
  registers : Nat → Nat
  frame : Nat → Words
  output : Nat → Words

def execute (state : State) : Instruction → State
  | .load slot half register => { state with registers := Function.update state.registers register (pair (state.frame slot) half) }
  | .store register slot half => { state with output := Function.update state.output slot (writePair (state.output slot) half (state.registers register)) }

def run : List Instruction → State → State
  | [], state => state
  | instruction :: rest, state => run rest (execute state instruction)

def Bounded (state : State) : Prop :=
  (∀ i, state.registers i < radix ^ 2) ∧ (∀ i, bounded (state.frame i)) ∧ ∀ i, bounded (state.output i)

theorem execute_bound (state : State) (instruction : Instruction) (within : Bounded state) : Bounded (execute state instruction) := by
  cases instruction with
  | load slot half register =>
      refine ⟨?_, within.2⟩
      intro index
      by_cases same : index = register
      · subst index; simpa only [execute, Function.update_self] using pair_bounded _ (within.2.1 slot) half
      · simpa only [execute, Function.update_of_ne same] using within.1 index
  | store register slot half =>
      refine ⟨within.1, within.2.1, ?_⟩
      intro index
      by_cases same : index = slot
      · subst index; simpa only [execute, Function.update_self] using write_bounded _ (within.2.2 slot) half _ (within.1 register)
      · simpa only [execute, Function.update_of_ne same] using within.2.2 index

theorem run_bound (state : State) (code : List Instruction) (within : Bounded state) : Bounded (run code state) := by
  induction code generalizing state with
  | nil => exact within
  | cons first rest ih => exact ih (execute state first) (execute_bound state first within)

theorem every_prefix (state : State) (code : List Instruction) (within : Bounded state) (count : Nat) :
    Bounded (run (code.take count) state) := run_bound state _ within

def copyProgram : List Instruction := [
  .load 6 0 0, .load 6 1 1, .load 7 0 2, .load 7 1 3, .load 8 0 4, .load 8 1 5,
  .store 0 0 0, .store 1 0 1, .store 2 1 0, .store 3 1 1, .store 4 2 0, .store 5 2 1]

def result (state : State) : P256PointAlgebra.Point Words := ⟨state.output 0, state.output 1, state.output 2⟩

theorem complete_copy (state : State) (within : ∀ slot, bounded (state.frame slot)) :
    result (run copyProgram state) = ⟨state.frame 6, state.frame 7, state.frame 8⟩ := by
  simp [copyProgram, run, execute, result,
    both_halves _ _ (within 6), both_halves _ _ (within 7), both_halves _ _ (within 8)]

theorem instruction_count : copyProgram.length = 12 := rfl

end Cryptopals.P256VectorCopy
