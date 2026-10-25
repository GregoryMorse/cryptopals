import WordRegisterBounds

set_option autoImplicit false

/-! The source's self-XOR is represented by an explicit zeroing operation.
The operand equality is checked by the transcription, and this lemma proves
the word/flag arithmetic used by that representation. -/
namespace Cryptopals.WordRegisterClear

open WordRegisterMachine

theorem self_xor (radix : Nat) (state : State) (destination : Nat) :
    execute radix state (.clear destination) = writeFlag state destination
      (state.registers destination ^^^ state.registers destination) 0 := by
  rw [Nat.xor_self]
  rfl

theorem cleared_flag (radix : Nat) (state : State) (destination : Nat) :
    (execute radix state (.clear destination)).carry = 0 := rfl

end Cryptopals.WordRegisterClear
