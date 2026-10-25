import P256SelectLane

set_option autoImplicit false
set_option maxRecDepth 8192

/-! Arithmetic semantics of the complete p256Select listing. Table/output
addresses are relative to independent arrays; no pointer-alias or native
ABI assertion is made. JNE is interpreted by loop's tested AX counter. -/
namespace Cryptopals.P256SelectMachine

open P256CarryLimb P256SimdLane

inductive Instruction where
  | index | tableBase | outputBase
  | count : Nat → Instruction
  | low : Nat → Instruction
  | load : Nat → Nat → Instruction
  | store : Nat → Nat → Instruction
  | move : Nat → Nat → Instruction
  | xor : Nat → Nat → Instruction
  | and : Nat → Nat → Instruction
  | equal : Nat → Nat → Instruction
  | shuffle : Nat → Nat → Instruction
  | add : Nat → Nat → Instruction
  | sub : Nat → Nat → Instruction
  | advance : Nat → Instruction
  | decrement | jump | ret
  deriving DecidableEq

structure State where
  vectors : Nat → Nat
  ax : Nat
  di : Nat
  output : Nat → Nat

def put (state : State) (register value : Nat) : State :=
  { state with vectors := Function.update state.vectors register value }

def pair (memory : Nat → Nat) (address : Nat) : Nat := memory address + radix * memory (address + 1)

def write (memory : Nat → Nat) (address value : Nat) : Nat → Nat :=
  Function.update (Function.update memory address (value % radix)) (address + 1) (value / radix)

def execute (table : Nat → Nat) (index : Nat) (state : State) : Instruction → State
  | .index => { state with ax := index % radix }
  | .tableBase => { state with di := 0 }
  | .outputBase => state
  | .count value => { state with ax := value % radix }
  | .low destination => put state destination (state.ax % laneRadix)
  | .load offset destination => put state destination (pair table ((state.di + offset) / 8))
  | .store source offset => { state with output := write state.output (offset / 8) (state.vectors source) }
  | .move source destination => put state destination (state.vectors source)
  | .xor source destination => put state destination (Nat.xor (state.vectors destination) (state.vectors source))
  | .and source destination => put state destination (Nat.land (state.vectors destination) (state.vectors source))
  | .equal source destination => put state destination (P256SimdLane.compare (state.vectors destination) (state.vectors source))
  | .shuffle source destination => put state destination (shuffle0 (state.vectors source))
  | .add source destination => put state destination (P256SelectLane.add (state.vectors destination) (state.vectors source))
  | .sub source destination => put state destination (P256SelectLane.sub (state.vectors destination) (state.vectors source))
  | .advance amount => { state with di := (state.di + amount) % radix }
  | .decrement => { state with ax := (state.ax + radix - 1) % radix }
  | .jump | .ret => state

def run (table : Nat → Nat) (index : Nat) : List Instruction → State → State
  | [], state => state
  | instruction :: rest, state => run table index rest (execute table index state instruction)

def loop (table : Nat → Nat) (index : Nat) (body : List Instruction) : Nat → State → State
  | 0, state => state
  | fuel + 1, state => if state.ax = 0 then state else loop table index body fuel (run table index body state)

def Bounded (state : State) : Prop :=
  (∀ i, state.vectors i < vectorRadix) ∧ state.ax < radix ∧ state.di < radix ∧ ∀ i, state.output i < radix

theorem pair_bound (table : Nat → Nat) (within : ∀ i, table i < radix) (address : Nat) : pair table address < vectorRadix := by
  have lo := within address
  have hi := within (address + 1)
  unfold pair vectorRadix radix at *
  omega

theorem put_bound (state : State) (register value : Nat) (within : Bounded state)
    (valueBound : value < vectorRadix) : Bounded (put state register value) := by
  refine ⟨?_, within.2⟩
  intro i
  by_cases same : i = register
  · subst i; simpa only [put, Function.update_self] using valueBound
  · simpa only [put, Function.update_of_ne same] using within.1 i

theorem write_bound (memory : Nat → Nat) (within : ∀ i, memory i < radix) (address value : Nat)
    (valueBound : value < vectorRadix) : ∀ i, write memory address value i < radix := by
  intro i
  by_cases high : i = address + 1
  · subst i
    simp only [write, Function.update_self]
    apply (Nat.div_lt_iff_lt_mul (by decide : 0 < radix)).2
    change value < 2 ^ 64 * 2 ^ 64
    norm_num
    exact valueBound
  · by_cases low : i = address
    · subst i
      simp only [write, Function.update_of_ne high, Function.update_self]
      exact Nat.mod_lt _ (by decide)
    · simpa only [write, Function.update_of_ne high, Function.update_of_ne low] using within i

theorem execute_bound (table : Nat → Nat) (index : Nat) (state : State) (instruction : Instruction)
    (tableBound : ∀ i, table i < radix) (within : Bounded state) : Bounded (execute table index state instruction) := by
  cases instruction with
  | index => exact ⟨within.1, Nat.mod_lt _ (by decide), within.2.2⟩
  | tableBase => exact ⟨within.1, within.2.1, (by decide : 0 < radix), within.2.2.2⟩
  | outputBase | jump | ret => exact within
  | count value => exact ⟨within.1, Nat.mod_lt _ (by decide), within.2.2⟩
  | low destination => exact put_bound state destination _ within (lt_trans (Nat.mod_lt _ (by decide)) (by decide : laneRadix < vectorRadix))
  | load offset destination => exact put_bound state destination _ within (pair_bound table tableBound _)
  | store source offset => exact ⟨within.1, within.2.1, within.2.2.1, write_bound _ within.2.2.2 _ _ (within.1 source)⟩
  | move source destination => exact put_bound state destination _ within (within.1 source)
  | xor source destination => exact put_bound state destination _ within (xor_bound _ _ (within.1 destination) (within.1 source))
  | and source destination => exact put_bound state destination _ within (and_bound _ _ (within.1 source))
  | equal source destination => exact put_bound state destination _ within (compare_bound _ _)
  | shuffle source destination => exact put_bound state destination _ within (shuffle_bound _)
  | add source destination => exact put_bound state destination _ within (P256SelectLane.add_bound _ _)
  | sub source destination => exact put_bound state destination _ within (P256SelectLane.sub_bound _ _)
  | advance amount => exact ⟨within.1, within.2.1, Nat.mod_lt _ (by decide), within.2.2.2⟩
  | decrement =>
      change Bounded { state with ax := (state.ax + radix - 1) % radix }
      exact ⟨within.1, Nat.mod_lt _ (by decide : 0 < radix), within.2.2⟩

theorem run_bound (table : Nat → Nat) (index : Nat) (state : State) (code : List Instruction)
    (tableBound : ∀ i, table i < radix) (within : Bounded state) : Bounded (run table index code state) := by
  induction code generalizing state with
  | nil => exact within
  | cons first rest ih => exact ih (execute table index state first) (execute_bound table index state first tableBound within)

theorem every_prefix (table : Nat → Nat) (index : Nat) (state : State) (code : List Instruction)
    (tableBound : ∀ i, table i < radix) (within : Bounded state) (count : Nat) :
    Bounded (run table index (code.take count) state) := run_bound table index state _ tableBound within

theorem loop_bound (table : Nat → Nat) (index : Nat) (state : State) (body : List Instruction) (fuel : Nat)
    (tableBound : ∀ i, table i < radix) (within : Bounded state) : Bounded (loop table index body fuel state) := by
  induction fuel generalizing state with
  | zero => exact within
  | succ fuel ih =>
      simp only [loop]
      split_ifs
      · exact within
      · exact ih _ (run_bound table index state body tableBound within)

theorem run_append (table : Nat → Nat) (index : Nat) (left right : List Instruction) (state : State) :
    run table index (left ++ right) state = run table index right (run table index left state) := by
  induction left generalizing state with
  | nil => rfl
  | cons first rest ih => exact ih (execute table index state first)

end Cryptopals.P256SelectMachine
