import P256SimdLane

set_option autoImplicit false

/-! Literal MOVL/MOVOU, PXOR/PAND/PANDN, PCMPEQL and PSHUFD-$0
semantics for the mixed-add value tail. Pointer administration is outside
this independent-array arithmetic model. -/
namespace Cryptopals.P256SimdMachine

open P256CarryLimb P256SimdLane

inductive Flag where
  | selector
  | zero
  deriving DecidableEq

inductive Instruction where
  | flag : Flag → Nat → Instruction
  | scalar : Nat → Nat → Instruction
  | load : Nat → Nat → Nat → Instruction
  | constant : Nat → Nat → Instruction
  | store : Nat → Nat → Nat → Instruction
  | move : Nat → Nat → Instruction
  | xor : Nat → Nat → Instruction
  | and : Nat → Nat → Instruction
  | andNot : Nat → Nat → Instruction
  | equal : Nat → Nat → Instruction
  | shuffle : Nat → Nat → Instruction
  deriving DecidableEq

structure State where
  vectors : Nat → Nat
  scalars : Nat → Nat
  frame : Nat → Words
  output : Nat → Words

def put (state : State) (register value : Nat) : State :=
  { state with vectors := Function.update state.vectors register value }

def flagValue (selector zeroFlag : Nat) : Flag → Nat
  | .selector => selector
  | .zero => zeroFlag

def execute (one : Words) (selector zeroFlag : Nat) (state : State) : Instruction → State
  | .flag flag destination =>
      { state with scalars := Function.update state.scalars destination (flagValue selector zeroFlag flag % laneRadix) }
  | .scalar source destination => put state destination (state.scalars source % laneRadix)
  | .load slot half destination => put state destination (P256VectorCopy.pair (state.frame slot) half)
  | .constant half destination => put state destination (P256VectorCopy.pair one half)
  | .store source slot half => { state with output := Function.update state.output slot (P256VectorCopy.writePair (state.output slot) half (state.vectors source)) }
  | .move source destination => put state destination (state.vectors source)
  | .xor source destination => put state destination (Nat.xor (state.vectors destination) (state.vectors source))
  | .and source destination => put state destination (Nat.land (state.vectors destination) (state.vectors source))
  | .andNot source destination => put state destination
      (Nat.land (Nat.xor (state.vectors destination) mask) (state.vectors source))
  | .equal source destination => put state destination (compare (state.vectors destination) (state.vectors source))
  | .shuffle source destination => put state destination (shuffle0 (state.vectors source))

def run (one : Words) (selector zeroFlag : Nat) : List Instruction → State → State
  | [], state => state
  | instruction :: rest, state => run one selector zeroFlag rest (execute one selector zeroFlag state instruction)

def Bounded (state : State) : Prop :=
  (∀ i, state.vectors i < vectorRadix) ∧ (∀ i, state.scalars i < laneRadix) ∧
    (∀ i, bounded (state.frame i)) ∧ ∀ i, bounded (state.output i)

theorem put_bound (state : State) (register value : Nat) (within : Bounded state)
    (valueBound : value < vectorRadix) : Bounded (put state register value) := by
  refine ⟨?_, within.2⟩
  intro index
  by_cases same : index = register
  · subst index; simpa only [put, Function.update_self] using valueBound
  · simpa only [put, Function.update_of_ne same] using within.1 index

theorem execute_bound (one : Words) (selector zeroFlag : Nat) (state : State)
    (instruction : Instruction) (oneBound : bounded one) (within : Bounded state) :
    Bounded (execute one selector zeroFlag state instruction) := by
  cases instruction with
  | flag flag destination =>
      refine ⟨within.1, ?_, within.2.2⟩
      intro index
      by_cases same : index = destination
      · subst index
        simpa only [execute, Function.update_self] using
          (Nat.mod_lt (flagValue selector zeroFlag flag) (by decide : 0 < laneRadix))
      · simpa only [execute, Function.update_of_ne same] using within.2.1 index
  | scalar source destination =>
      exact put_bound state destination _ within (lt_trans
        (Nat.mod_lt _ (by decide : 0 < laneRadix)) (by decide : laneRadix < vectorRadix))
  | load slot half destination =>
      exact put_bound state destination _ within
        (word_vector_radix ▸ P256VectorCopy.pair_bounded _ (within.2.2.1 slot) half)
  | constant half destination =>
      exact put_bound state destination _ within
        (word_vector_radix ▸ P256VectorCopy.pair_bounded one oneBound half)
  | store source slot half =>
      refine ⟨within.1, within.2.1, within.2.2.1, ?_⟩
      intro index
      by_cases same : index = slot
      · subst index
        simpa only [execute, Function.update_self] using
          (P256VectorCopy.write_bounded _ (within.2.2.2 slot) half _ (word_vector_radix.symm ▸ within.1 source))
      · simpa only [execute, Function.update_of_ne same] using within.2.2.2 index
  | move source destination => exact put_bound state destination _ within (within.1 source)
  | xor source destination => exact put_bound state destination _ within (xor_bound _ _ (within.1 destination) (within.1 source))
  | and source destination => exact put_bound state destination _ within (and_bound _ _ (within.1 source))
  | andNot source destination => exact put_bound state destination _ within (and_bound _ _ (within.1 source))
  | equal source destination => exact put_bound state destination _ within (compare_bound _ _)
  | shuffle source destination => exact put_bound state destination _ within (shuffle_bound _)

theorem run_bound (one : Words) (selector zeroFlag : Nat) (state : State) (code : List Instruction)
    (oneBound : bounded one) (within : Bounded state) : Bounded (run one selector zeroFlag code state) := by
  induction code generalizing state with
  | nil => exact within
  | cons first rest ih => exact ih (execute one selector zeroFlag state first) (execute_bound one selector zeroFlag state first oneBound within)

theorem every_prefix (one : Words) (selector zeroFlag : Nat) (state : State) (code : List Instruction)
    (oneBound : bounded one) (within : Bounded state) (count : Nat) :
    Bounded (run one selector zeroFlag (code.take count) state) := run_bound one selector zeroFlag state _ oneBound within

theorem run_append (one : Words) (selector zeroFlag : Nat) (left right : List Instruction) (state : State) :
    run one selector zeroFlag (left ++ right) state = run one selector zeroFlag right (run one selector zeroFlag left state) := by
  induction left generalizing state with
  | nil => rfl
  | cons first rest ih => exact ih (execute one selector zeroFlag state first)

end Cryptopals.P256SimdMachine
