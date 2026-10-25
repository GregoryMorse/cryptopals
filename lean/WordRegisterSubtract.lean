import WordRegisterFrame
import P256CarryLimb

set_option autoImplicit false

/-! Carry-chain and conditional-move normal forms. The common register
update lies outside the conditional, avoiding expansion into state trees. -/
namespace Cryptopals.WordRegisterSubtract

open WordRegisterMachine P256CarryLimb

theorem sub_instruction (state : State) (source : Operand) (destination : Nat) :
    execute radix state (.sub source destination) =
      writeFlag state destination (subStep (state.registers destination) (WordRegisterMachine.read state source) 0).1
        (subStep (state.registers destination) (WordRegisterMachine.read state source) 0).2 := by
  dsimp only [execute, subtract, subStep]
  split_ifs <;> rfl

theorem sbb_instruction (state : State) (source : Operand) (destination : Nat) :
    execute radix state (.sbb source destination) =
      writeFlag state destination (subStep (state.registers destination) (WordRegisterMachine.read state source) state.carry).1
        (subStep (state.registers destination) (WordRegisterMachine.read state source) state.carry).2 := by
  dsimp only [execute, subtract, subStep]
  split_ifs <;> rfl

theorem cmov_instruction (state : State) (source : Operand) (destination : Nat) :
    execute radix state (.cmov source destination) = put state destination
      (if state.carry = 1 then WordRegisterMachine.read state source else state.registers destination) := by
  by_cases flag : state.carry = 1
  · simp only [execute, flag, ↓reduceIte]
  · simp only [execute, flag, ↓reduceIte, put, Function.update_eq_self]

theorem mov_instruction (state : State) (source : Operand) (destination : Nat) :
    execute radix state (.mov source destination) = put state destination (WordRegisterMachine.read state source) := rfl

theorem words_ite (condition : Prop) [Decidable condition] (left right : Words) :
    (⟨if condition then left.w0 else right.w0, if condition then left.w1 else right.w1,
      if condition then left.w2 else right.w2, if condition then left.w3 else right.w3⟩ : Words) =
      if condition then left else right := by
  by_cases choice : condition <;> simp only [choice, ↓reduceIte]

end Cryptopals.WordRegisterSubtract
