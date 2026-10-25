import WordMultiplyAccumulate

set_option autoImplicit false

/-! A pure mathematical unsigned-word register machine. Registers are
natural-number indices; 0 and 1 are the implicit low/high multiply words.
Only the carry/borrow flag is modeled. Source word/shift domains are stated
by the refinement theorems, rather than a native processor/ABI claim. -/
namespace Cryptopals.WordRegisterMachine

structure State where
  registers : Nat → Nat
  carry : Nat

theorem state_ext (left right : State) (registers : left.registers = right.registers)
    (carry : left.carry = right.carry) : left = right := by
  cases left
  cases right
  cases registers
  cases carry
  rfl

inductive Operand where
  | reg : Nat → Operand
  | imm : Nat → Operand
  deriving DecidableEq

inductive Instruction where
  | mov : Operand → Nat → Instruction
  | mul : Operand → Instruction
  | add : Operand → Nat → Instruction
  | adc : Operand → Nat → Instruction
  | sub : Operand → Nat → Instruction
  | sbb : Operand → Nat → Instruction
  | shl : Nat → Nat → Instruction
  | shr : Nat → Nat → Instruction
  | cmov : Operand → Nat → Instruction
  | clear : Nat → Instruction
  deriving DecidableEq

def read (state : State) : Operand → Nat
  | .reg index => state.registers index
  | .imm value => value

def put (state : State) (index value : Nat) : State :=
  { state with registers := Function.update state.registers index value }

def writeFlag (state : State) (index value flag : Nat) : State :=
  { registers := Function.update state.registers index value, carry := flag }

def add (radix : Nat) (state : State) (source : Operand) (destination incoming : Nat) : State :=
  let total := state.registers destination + read state source + incoming
  writeFlag state destination (total % radix) (total / radix)

def subtract (radix : Nat) (state : State) (source : Operand) (destination incoming : Nat) : State :=
  let right := read state source + incoming
  let left := state.registers destination
  if left < right then writeFlag state destination (left + radix - right) 1
  else writeFlag state destination (left - right) 0

def execute (radix : Nat) (state : State) : Instruction → State
  | .mov source destination => put state destination (read state source)
  | .mul source =>
      let value := state.registers 0 * read state source
      let high := value / radix
      { registers := Function.update (Function.update state.registers 0 (value % radix)) 1 high,
        carry := if high = 0 then 0 else 1 }
  | .add source destination => add radix state source destination 0
  | .adc source destination => add radix state source destination state.carry
  | .sub source destination => subtract radix state source destination 0
  | .sbb source destination => subtract radix state source destination state.carry
  | .shl count destination =>
      writeFlag state destination ((state.registers destination * 2 ^ count) % radix)
        ((state.registers destination / 2 ^ (64 - count)) % 2)
  | .shr count destination =>
      writeFlag state destination (state.registers destination / 2 ^ count)
        ((state.registers destination / 2 ^ (count - 1)) % 2)
  | .cmov source destination =>
      if state.carry = 1 then put state destination (read state source) else state
  | .clear destination => writeFlag state destination 0 0

def run (radix : Nat) : List Instruction → State → State
  | [], state => state
  | instruction :: remaining, state => run radix remaining (execute radix state instruction)

theorem run_append (radix : Nat) (left right : List Instruction) (state : State) :
    run radix (left ++ right) state = run radix right (run radix left state) := by
  induction left generalizing state with
  | nil => rfl
  | cons instruction rest ih => exact ih (execute radix state instruction)

theorem mov_preserves_flag (radix : Nat) (state : State) (source : Operand) (destination : Nat) :
    (execute radix state (.mov source destination)).carry = state.carry := rfl

theorem cmov_preserves_flag (radix : Nat) (state : State) (source : Operand) (destination : Nat) :
    (execute radix state (.cmov source destination)).carry = state.carry := by
  simp only [execute]
  split <;> rfl

theorem put_read_same (state : State) (index value : Nat) : (put state index value).registers index = value := by
  simp [put]

theorem put_read_other (state : State) (index other value : Nat) (different : other ≠ index) :
    (put state index value).registers other = state.registers other := by
  simp only [put, Function.update_of_ne different]

theorem add_contract (radix : Nat) (state : State) (source : Operand) (destination incoming : Nat)
    (positive : 0 < radix) (leftBound : state.registers destination < radix)
    (rightBound : read state source < radix) (bit : incoming ≤ 1) :
    (add radix state source destination incoming).registers destination < radix ∧
      (add radix state source destination incoming).carry ≤ 1 ∧
      (add radix state source destination incoming).registers destination +
        radix * (add radix state source destination incoming).carry =
        state.registers destination + read state source + incoming := by
  have total : state.registers destination + read state source + incoming < 2 * radix := by omega
  have quotient : (state.registers destination + read state source + incoming) / radix < 2 :=
    (Nat.div_lt_iff_lt_mul positive).2 total
  have bitBound : (state.registers destination + read state source + incoming) / radix ≤ 1 := by omega
  simpa only [add, writeFlag, Function.update_self] using
    And.intro (Nat.mod_lt (state.registers destination + read state source + incoming) positive)
      (And.intro bitBound (Nat.mod_add_div (state.registers destination + read state source + incoming) radix))

end Cryptopals.WordRegisterMachine
