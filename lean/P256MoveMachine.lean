import P256SelectMachine

set_option autoImplicit false
set_option maxRecDepth 2048

/-! The actual conditional-copy SIMD operations, including its fused
PANDN memory operand. State and word stores reuse the proved array model. -/
namespace Cryptopals.P256MoveMachine

open P256CarryLimb P256SimdLane P256SelectMachine

inductive Instruction where
  | pointer | ret
  | condition : Nat → Instruction
  | loadRight : Nat → Nat → Instruction
  | andNotLeft : Nat → Nat → Instruction
  | store : Nat → Nat → Instruction
  | move : Nat → Nat → Instruction
  | xor : Nat → Nat → Instruction
  | and : Nat → Nat → Instruction
  | equal : Nat → Nat → Instruction
  | shuffle : Nat → Nat → Instruction
  deriving DecidableEq

def execute (left right : Nat → Nat) (condition : Nat) (state : State) : Instruction → State
  | .pointer | .ret => state
  | .condition destination => put state destination (condition % radix)
  | .loadRight offset destination => put state destination (pair right (offset / 8))
  | .andNotLeft offset destination => put state destination
      (Nat.land (Nat.xor (state.vectors destination) mask) (pair left (offset / 8)))
  | .store source offset => { state with output := write state.output (offset / 8) (state.vectors source) }
  | .move source destination => put state destination (state.vectors source)
  | .xor source destination => put state destination (Nat.xor (state.vectors destination) (state.vectors source))
  | .and source destination => put state destination (Nat.land (state.vectors destination) (state.vectors source))
  | .equal source destination => put state destination (P256SimdLane.compare (state.vectors destination) (state.vectors source))
  | .shuffle source destination => put state destination (shuffle0 (state.vectors source))

def run (left right : Nat → Nat) (condition : Nat) : List Instruction → State → State
  | [], state => state
  | instruction :: rest, state => run left right condition rest (execute left right condition state instruction)

theorem execute_bound (left right : Nat → Nat) (condition : Nat) (state : State) (instruction : Instruction)
    (leftBound : ∀ i, left i < radix) (rightBound : ∀ i, right i < radix) (within : Bounded state) :
    Bounded (execute left right condition state instruction) := by
  cases instruction with
  | pointer | ret => exact within
  | condition destination =>
      exact put_bound state destination _ within
        (lt_trans (Nat.mod_lt _ (by decide : 0 < radix)) (by decide : radix < vectorRadix))
  | loadRight offset destination => exact put_bound state destination _ within (pair_bound right rightBound _)
  | andNotLeft offset destination => exact put_bound state destination _ within (and_bound _ _ (pair_bound left leftBound _))
  | store source offset => exact ⟨within.1, within.2.1, within.2.2.1, write_bound _ within.2.2.2 _ _ (within.1 source)⟩
  | move source destination => exact put_bound state destination _ within (within.1 source)
  | xor source destination => exact put_bound state destination _ within (xor_bound _ _ (within.1 destination) (within.1 source))
  | and source destination => exact put_bound state destination _ within (and_bound _ _ (within.1 source))
  | equal source destination => exact put_bound state destination _ within (compare_bound _ _)
  | shuffle source destination => exact put_bound state destination _ within (shuffle_bound _)

theorem run_bound (left right : Nat → Nat) (condition : Nat) (state : State) (code : List Instruction)
    (leftBound : ∀ i, left i < radix) (rightBound : ∀ i, right i < radix) (within : Bounded state) :
    Bounded (run left right condition code state) := by
  induction code generalizing state with
  | nil => exact within
  | cons first rest ih =>
      exact ih (execute left right condition state first)
        (execute_bound left right condition state first leftBound rightBound within)

theorem every_prefix (left right : Nat → Nat) (condition : Nat) (state : State) (code : List Instruction) (count : Nat)
    (leftBound : ∀ i, left i < radix) (rightBound : ∀ i, right i < radix) (within : Bounded state) :
    Bounded (run left right condition (code.take count) state) := run_bound left right condition state _ leftBound rightBound within

end Cryptopals.P256MoveMachine
