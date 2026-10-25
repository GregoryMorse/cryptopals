import WordRegisterMachine

set_option autoImplicit false

/-! Injective register renaming commutes with the complete word machine.
The two implicit MUL registers must remain fixed. This is a mathematical
state/word-address correspondence, not a claim about a native ABI. -/
namespace Cryptopals.WordRegisterRenaming

open WordRegisterMachine

def operand (mapping : Nat → Nat) : Operand → Operand
  | .reg index => .reg (mapping index)
  | .imm value => .imm value

def instruction (mapping : Nat → Nat) : Instruction → Instruction
  | .mov source destination => .mov (operand mapping source) (mapping destination)
  | .mul source => .mul (operand mapping source)
  | .add source destination => .add (operand mapping source) (mapping destination)
  | .adc source destination => .adc (operand mapping source) (mapping destination)
  | .sub source destination => .sub (operand mapping source) (mapping destination)
  | .sbb source destination => .sbb (operand mapping source) (mapping destination)
  | .shl count destination => .shl count (mapping destination)
  | .shr count destination => .shr count (mapping destination)
  | .cmov source destination => .cmov (operand mapping source) (mapping destination)
  | .clear destination => .clear (mapping destination)

def project (mapping : Nat → Nat) (state : State) : State :=
  ⟨state.registers ∘ mapping, state.carry⟩

theorem read_project (mapping : Nat → Nat) (state : State) (source : Operand) :
    WordRegisterMachine.read (project mapping state) source = WordRegisterMachine.read state (operand mapping source) := by
  cases source <;> rfl

theorem update_project (mapping : Nat → Nat) (injective : Function.Injective mapping)
    (registers : Nat → Nat) (index value : Nat) :
    Function.update registers (mapping index) value ∘ mapping = Function.update (registers ∘ mapping) index value :=
  Function.update_comp_eq_of_injective registers injective index value

theorem put_project (mapping : Nat → Nat) (injective : Function.Injective mapping)
    (state : State) (index value : Nat) :
    project mapping (put state (mapping index) value) = put (project mapping state) index value := by
  apply state_ext
  · exact update_project mapping injective state.registers index value
  · rfl

theorem write_project (mapping : Nat → Nat) (injective : Function.Injective mapping)
    (state : State) (index value flag : Nat) :
    project mapping (writeFlag state (mapping index) value flag) = writeFlag (project mapping state) index value flag := by
  apply state_ext
  · exact update_project mapping injective state.registers index value
  · rfl

theorem add_project (radix : Nat) (mapping : Nat → Nat) (injective : Function.Injective mapping)
    (state : State) (source : Operand) (destination incoming : Nat) :
    project mapping (WordRegisterMachine.add radix state (operand mapping source) (mapping destination) incoming) =
      WordRegisterMachine.add radix (project mapping state) source destination incoming := by
  dsimp only [WordRegisterMachine.add]
  rw [write_project mapping injective, read_project]
  rfl

theorem subtract_project (radix : Nat) (mapping : Nat → Nat) (injective : Function.Injective mapping)
    (state : State) (source : Operand) (destination incoming : Nat) :
    project mapping (subtract radix state (operand mapping source) (mapping destination) incoming) =
      subtract radix (project mapping state) source destination incoming := by
  by_cases borrow : state.registers (mapping destination) < WordRegisterMachine.read state (operand mapping source) + incoming
  · have projected : (project mapping state).registers destination < WordRegisterMachine.read (project mapping state) source + incoming := by
      rw [read_project]
      exact borrow
    simp only [subtract, borrow, projected, ↓reduceIte]
    rw [read_project]
    exact write_project mapping injective state destination _ 1
  · have projected : ¬(project mapping state).registers destination < WordRegisterMachine.read (project mapping state) source + incoming := by
      rw [read_project]
      exact borrow
    simp only [subtract, borrow, projected, ↓reduceIte]
    rw [read_project]
    exact write_project mapping injective state destination _ 0

theorem mul_as_updates (radix : Nat) (state : State) (source : Operand) :
    let value := state.registers 0 * WordRegisterMachine.read state source
    execute radix state (.mul source) = writeFlag (put state 0 (value % radix)) 1 (value / radix)
      (if value / radix = 0 then 0 else 1) := rfl

theorem execute_project (radix : Nat) (mapping : Nat → Nat) (injective : Function.Injective mapping)
    (low : mapping 0 = 0) (high : mapping 1 = 1) (state : State) (code : Instruction) :
    project mapping (execute radix state (instruction mapping code)) = execute radix (project mapping state) code := by
  cases code with
  | mov source destination => simpa only [instruction, execute, read_project] using put_project mapping injective state destination (WordRegisterMachine.read (project mapping state) source)
  | mul source =>
      have valueEq : (project mapping state).registers 0 * WordRegisterMachine.read (project mapping state) source =
          state.registers 0 * WordRegisterMachine.read state (operand mapping source) := by
        rw [read_project]
        change state.registers (mapping 0) * _ = _
        rw [low]
      let value := state.registers 0 * WordRegisterMachine.read state (operand mapping source)
      dsimp only [instruction]
      rw [mul_as_updates, mul_as_updates, valueEq]
      exact (show project mapping (writeFlag (put state 0 (value % radix)) 1 (value / radix)
          (if value / radix = 0 then 0 else 1)) =
          writeFlag (project mapping (put state 0 (value % radix))) 1 (value / radix)
            (if value / radix = 0 then 0 else 1) by
          simpa only [high] using write_project mapping injective (put state 0 (value % radix)) 1
            (value / radix) (if value / radix = 0 then 0 else 1)).trans
        (congrArg (fun current => writeFlag current 1 (value / radix) (if value / radix = 0 then 0 else 1))
          (show project mapping (put state 0 (value % radix)) = put (project mapping state) 0 (value % radix) by
            simpa only [low] using put_project mapping injective state 0 (value % radix)))
  | add source destination => exact add_project radix mapping injective state source destination 0
  | adc source destination => exact add_project radix mapping injective state source destination state.carry
  | sub source destination => exact subtract_project radix mapping injective state source destination 0
  | sbb source destination => exact subtract_project radix mapping injective state source destination state.carry
  | shl count destination => exact write_project mapping injective state destination _ _
  | shr count destination => exact write_project mapping injective state destination _ _
  | cmov source destination =>
      dsimp only [instruction, execute]
      by_cases flag : state.carry = 1
      · have projected : (project mapping state).carry = 1 := flag
        rw [ite_eq_left flag, ite_eq_left projected, read_project]
        exact put_project mapping injective state destination _
      · have projected : ¬(project mapping state).carry = 1 := flag
        rw [ite_eq_right flag, ite_eq_right projected]
  | clear destination => exact write_project mapping injective state destination 0 0

theorem run_project (radix : Nat) (mapping : Nat → Nat) (injective : Function.Injective mapping)
    (low : mapping 0 = 0) (high : mapping 1 = 1) (state : State) (code : List Instruction) :
    project mapping (run radix (code.map (instruction mapping)) state) = run radix code (project mapping state) := by
  induction code generalizing state with
  | nil => rfl
  | cons current rest ih =>
      exact (ih (execute radix state (instruction mapping current))).trans
        (congrArg (run radix rest) (execute_project radix mapping injective low high state current))

end Cryptopals.WordRegisterRenaming
