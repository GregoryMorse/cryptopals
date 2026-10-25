import WordRegisterMachine

set_option autoImplicit false

/-! Exact instruction gadgets for the multiply rows. The final MOV of the
high word is deliberately outside each gadget, allowing its destination
to alias an input after the last multiplication that reads that input. -/
namespace Cryptopals.WordRegisterMac

open WordRegisterMachine

def fullCode (left right accumulator incoming : Nat) : List Instruction :=
  [.mov (.reg left) 0, .mul (.reg right), .add (.reg incoming) accumulator,
    .adc (.imm 0) 1, .add (.reg 0) accumulator, .adc (.imm 0) 1]

def shortCode (left right accumulator : Nat) : List Instruction :=
  [.mov (.reg left) 0, .mul (.reg right), .add (.reg 0) accumulator, .adc (.imm 0) 1]

def fullCarry (radix left right accumulator incoming : Nat) : Nat :=
  let multiplied := WordMultiplyAccumulate.product radix left right
  let first := WordMultiplyAccumulate.add radix accumulator incoming
  let second := WordMultiplyAccumulate.add radix first.1 multiplied.1
  (((multiplied.2 + first.2) % radix) + second.2) / radix

def model (radix : Nat) (state : State) (left right accumulator incoming : Nat) : State :=
  let a := state.registers left
  let b := state.registers right
  let current := state.registers accumulator
  let extra := state.registers incoming
  let product := WordMultiplyAccumulate.product radix a b
  let result := WordMultiplyAccumulate.mac radix a b current extra
  { registers := Function.update (Function.update (Function.update state.registers 0 product.1) 1 result.2)
      accumulator result.1,
    carry := fullCarry radix a b current extra }

theorem full_exact (radix : Nat) (state : State) (left right accumulator incoming : Nat)
    (rightLow : right ≠ 0) (accLow : accumulator ≠ 0) (accHigh : accumulator ≠ 1)
    (incomingLow : incoming ≠ 0) (incomingHigh : incoming ≠ 1) :
    run radix (fullCode left right accumulator incoming) state = model radix state left right accumulator incoming := by
  apply state_ext
  · funext register
    by_cases low : register = 0 <;> by_cases high : register = 1 <;> by_cases destination : register = accumulator <;>
      simp_all [fullCode, run, execute, WordRegisterMachine.add, WordRegisterMachine.read, put, writeFlag, Function.update_apply,
        model, WordMultiplyAccumulate.product, WordMultiplyAccumulate.mac, WordMultiplyAccumulate.add,
        eq_comm]
  · simp [fullCode, run, execute, WordRegisterMachine.add, WordRegisterMachine.read, put, writeFlag, model, fullCarry,
      WordMultiplyAccumulate.product, WordMultiplyAccumulate.mac, WordMultiplyAccumulate.add,
      rightLow, accLow, accHigh, incomingLow, incomingHigh,
      eq_comm]

theorem full_carry_zero (radix left right accumulator incoming : Nat) (positive : 0 < radix)
    (leftBound : left < radix) (rightBound : right < radix) (accBound : accumulator < radix)
    (incomingBound : incoming < radix) : fullCarry radix left right accumulator incoming = 0 := by
  have first := WordMultiplyAccumulate.mac_high_first_bound radix left right accumulator incoming
    positive leftBound rightBound accBound incomingBound
  have second := WordMultiplyAccumulate.mac_high_sum_bound radix left right accumulator incoming
    positive leftBound rightBound accBound incomingBound
  dsimp only [fullCarry]
  rw [Nat.mod_eq_of_lt first]
  exact Nat.div_eq_of_lt second

def shortValue (radix left right accumulator : Nat) : Nat × Nat :=
  let multiplied := WordMultiplyAccumulate.product radix left right
  let added := WordMultiplyAccumulate.add radix accumulator multiplied.1
  (added.1, (multiplied.2 + added.2) % radix)

def shortCarry (radix left right accumulator : Nat) : Nat :=
  let multiplied := WordMultiplyAccumulate.product radix left right
  let added := WordMultiplyAccumulate.add radix accumulator multiplied.1
  (multiplied.2 + added.2) / radix

def shortModel (radix : Nat) (state : State) (left right accumulator : Nat) : State :=
  let a := state.registers left
  let b := state.registers right
  let current := state.registers accumulator
  let product := WordMultiplyAccumulate.product radix a b
  let result := shortValue radix a b current
  { registers := Function.update (Function.update (Function.update state.registers 0 product.1) 1 result.2)
      accumulator result.1,
    carry := shortCarry radix a b current }

theorem short_exact (radix : Nat) (state : State) (left right accumulator : Nat)
    (rightLow : right ≠ 0) (accLow : accumulator ≠ 0) (accHigh : accumulator ≠ 1) :
    run radix (shortCode left right accumulator) state = shortModel radix state left right accumulator := by
  apply state_ext
  · funext register
    by_cases low : register = 0 <;> by_cases high : register = 1 <;> by_cases destination : register = accumulator <;>
      simp_all [shortCode, run, execute, WordRegisterMachine.add, WordRegisterMachine.read, put, writeFlag,
        Function.update_apply, shortModel, shortValue, WordMultiplyAccumulate.product, WordMultiplyAccumulate.add, eq_comm]
  · simp [shortCode, run, execute, WordRegisterMachine.add, WordRegisterMachine.read, put, writeFlag,
      shortModel, shortCarry, WordMultiplyAccumulate.product, WordMultiplyAccumulate.add,
      rightLow, accLow, accHigh, eq_comm]

theorem short_as_mac (radix left right accumulator : Nat) (positive : 0 < radix)
    (leftBound : left < radix) (rightBound : right < radix) (accBound : accumulator < radix) :
    shortValue radix left right accumulator = WordMultiplyAccumulate.mac radix left right accumulator 0 := by
  have highBound := (WordMultiplyAccumulate.product_bounds radix left right positive leftBound rightBound).2
  simp only [shortValue, WordMultiplyAccumulate.mac, WordMultiplyAccumulate.add, Nat.add_zero,
    Nat.mod_eq_of_lt accBound, Nat.div_eq_of_lt accBound, Nat.mod_eq_of_lt highBound]

theorem short_contract (radix left right accumulator : Nat) (positive : 0 < radix)
    (leftBound : left < radix) (rightBound : right < radix) (accBound : accumulator < radix) :
    (shortValue radix left right accumulator).1 < radix ∧
      (shortValue radix left right accumulator).2 < radix ∧
      (shortValue radix left right accumulator).1 + radix * (shortValue radix left right accumulator).2 =
        left * right + accumulator := by
  rw [short_as_mac radix left right accumulator positive leftBound rightBound accBound]
  exact ⟨(WordMultiplyAccumulate.mac_bounds radix left right accumulator 0 positive).1,
    (WordMultiplyAccumulate.mac_bounds radix left right accumulator 0 positive).2,
    by simpa only [Nat.add_zero] using (WordMultiplyAccumulate.mac_identity radix left right accumulator 0
      positive leftBound rightBound accBound positive)⟩

end Cryptopals.WordRegisterMac
