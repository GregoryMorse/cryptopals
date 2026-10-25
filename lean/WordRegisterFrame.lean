import WordRegisterMachine

set_option autoImplicit false

/-! Exact register frames for literal instruction lists. This protects
unwritten input/high-bank words without expanding irrelevant arithmetic. -/
namespace Cryptopals.WordRegisterFrame

open WordRegisterMachine

def writes : Instruction → List Nat
  | .mul _ => [0, 1]
  | .mov _ destination | .add _ destination | .adc _ destination |
    .sub _ destination | .sbb _ destination | .shl _ destination |
    .shr _ destination | .cmov _ destination | .clear destination => [destination]

theorem execute_preserves (radix : Nat) (state : State) (instruction : Instruction) (index : Nat)
    (outside : index ∉ writes instruction) :
    (execute radix state instruction).registers index = state.registers index := by
  cases instruction <;> simp only [writes, List.mem_cons, List.not_mem_nil, or_false, not_or] at outside
  all_goals simp_all [execute, WordRegisterMachine.add, subtract, put, writeFlag]
  all_goals split_ifs <;> simp_all

theorem run_preserves (radix : Nat) (state : State) (code : List Instruction) (index : Nat)
    (outside : ∀ instruction ∈ code, index ∉ writes instruction) :
    (run radix code state).registers index = state.registers index := by
  induction code generalizing state with
  | nil => rfl
  | cons instruction rest ih =>
      exact (ih (execute radix state instruction) (fun next member => outside next (by simp [member]))).trans
        (execute_preserves radix state instruction index (outside instruction (by simp)))

end Cryptopals.WordRegisterFrame
