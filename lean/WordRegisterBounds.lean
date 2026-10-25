import WordRegisterMachine

set_option autoImplicit false

/-! All intermediate register and flag bounds for the word machine.
Immediate operands and nonzero 64-bit shift counts are checked explicitly;
the complete execution and every finite instruction prefix preserve bounds. -/
namespace Cryptopals.WordRegisterBounds

open WordRegisterMachine

def Bounded (radix : Nat) (state : State) : Prop :=
  (∀ index, state.registers index < radix) ∧ state.carry ≤ 1

def operandCheck (radix : Nat) : Operand → Bool
  | .reg _ => true
  | .imm value => decide (value < radix)

def instructionCheck (radix : Nat) : Instruction → Bool
  | .mov source _ | .mul source | .add source _ | .adc source _ |
    .sub source _ | .sbb source _ | .cmov source _ => operandCheck radix source
  | .shl count _ | .shr count _ => decide (0 < count ∧ count < 64)
  | .clear _ => true

def codeCheck (radix : Nat) (code : List Instruction) : Bool := code.all (instructionCheck radix)

theorem read_bound (radix : Nat) (state : State) (source : Operand) (within : Bounded radix state)
    (checked : operandCheck radix source = true) : WordRegisterMachine.read state source < radix := by
  cases source with
  | reg index => exact within.1 index
  | imm value => exact of_decide_eq_true checked

theorem write_bound (radix : Nat) (state : State) (destination value flag : Nat)
    (within : Bounded radix state) (valueBound : value < radix) (flagBound : flag ≤ 1) :
    Bounded radix (writeFlag state destination value flag) := by
  refine ⟨?_, flagBound⟩
  intro index
  by_cases same : index = destination
  · subst index
    simpa only [writeFlag, Function.update_self] using valueBound
  · simpa only [writeFlag, Function.update_of_ne same] using within.1 index

theorem put_bound (radix : Nat) (state : State) (destination value : Nat)
    (within : Bounded radix state) (valueBound : value < radix) : Bounded radix (put state destination value) :=
  write_bound radix state destination value state.carry within valueBound within.2

theorem add_bound (radix : Nat) (state : State) (source : Operand) (destination incoming : Nat)
    (positive : 0 < radix) (within : Bounded radix state) (checked : operandCheck radix source = true)
    (incomingBound : incoming ≤ 1) : Bounded radix (WordRegisterMachine.add radix state source destination incoming) := by
  have current := add_contract radix state source destination incoming positive (within.1 destination)
    (read_bound radix state source within checked) incomingBound
  have wordBound : (state.registers destination + WordRegisterMachine.read state source + incoming) % radix < radix :=
    Nat.mod_lt _ positive
  exact write_bound radix state destination
    ((state.registers destination + WordRegisterMachine.read state source + incoming) % radix)
    ((state.registers destination + WordRegisterMachine.read state source + incoming) / radix)
    within wordBound current.2.1

theorem subtract_bound (radix : Nat) (state : State) (source : Operand) (destination incoming : Nat)
    (within : Bounded radix state) (checked : operandCheck radix source = true) (incomingBound : incoming ≤ 1) :
    Bounded radix (subtract radix state source destination incoming) := by
  have leftBound := within.1 destination
  have rightBound := read_bound radix state source within checked
  dsimp only [subtract]
  split_ifs with borrow
  · exact write_bound radix state destination _ 1 within (by omega) (by omega)
  · exact write_bound radix state destination _ 0 within (by omega) (by omega)

theorem mod_bit (value : Nat) : value % 2 ≤ 1 := by
  have := Nat.mod_lt value (by decide : 0 < 2)
  omega

theorem multiply_bound (radix : Nat) (state : State) (source : Operand)
    (positive : 0 < radix) (within : Bounded radix state) (checked : operandCheck radix source = true) :
    Bounded radix (execute radix state (.mul source)) := by
  have product := WordMultiplyAccumulate.product_bounds radix (state.registers 0) (WordRegisterMachine.read state source)
    positive (within.1 0) (read_bound radix state source within checked)
  have low := put_bound radix state 0 ((state.registers 0 * WordRegisterMachine.read state source) % radix) within product.1
  have flag : (if state.registers 0 * WordRegisterMachine.read state source / radix = 0 then 0 else 1) ≤ 1 := by
    split_ifs <;> omega
  exact write_bound radix (put state 0 ((state.registers 0 * WordRegisterMachine.read state source) % radix)) 1
    ((state.registers 0 * WordRegisterMachine.read state source) / radix) _ low product.2 flag

theorem execute_bound (radix : Nat) (state : State) (instruction : Instruction)
    (positive : 0 < radix) (within : Bounded radix state) (checked : instructionCheck radix instruction = true) :
    Bounded radix (execute radix state instruction) := by
  cases instruction with
  | mov source destination => exact put_bound radix state destination _ within (read_bound radix state source within checked)
  | mul source => exact multiply_bound radix state source positive within checked
  | add source destination => exact add_bound radix state source destination 0 positive within checked (by omega)
  | adc source destination => exact add_bound radix state source destination state.carry positive within checked within.2
  | sub source destination => exact subtract_bound radix state source destination 0 within checked (by omega)
  | sbb source destination => exact subtract_bound radix state source destination state.carry within checked within.2
  | shl count destination => exact write_bound radix state destination _ _ within (Nat.mod_lt _ positive) (mod_bit _)
  | shr count destination =>
      exact write_bound radix state destination _ _ within
        (lt_of_le_of_lt (Nat.div_le_self _ _) (within.1 destination)) (mod_bit _)
  | cmov source destination =>
      dsimp only [execute]
      split
      · exact put_bound radix state destination _ within (read_bound radix state source within checked)
      · exact within
  | clear destination => exact write_bound radix state destination 0 0 within positive (by omega)

theorem run_bound (radix : Nat) (state : State) (code : List Instruction)
    (positive : 0 < radix) (within : Bounded radix state) (checked : codeCheck radix code = true) :
    Bounded radix (run radix code state) := by
  induction code generalizing state with
  | nil => exact within
  | cons instruction rest ih =>
      have checks := List.all_eq_true.1 checked
      have current := execute_bound radix state instruction positive within (checks instruction (by simp))
      exact ih (execute radix state instruction) current (List.all_eq_true.2 (fun next member => checks next (by simp [member])))

theorem prefix_bound (radix : Nat) (state : State) (code : List Instruction) (count : Nat)
    (positive : 0 < radix) (within : Bounded radix state) (checked : codeCheck radix code = true) :
    Bounded radix (run radix (code.take count) state) :=
  run_bound radix state (code.take count) positive within
    (List.all_eq_true.2 (fun instruction member => List.all_eq_true.1 checked instruction
      (List.mem_of_mem_take member)))

end Cryptopals.WordRegisterBounds
