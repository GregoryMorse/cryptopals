import P256ScalarPrefixes
import P256TableWork
import P256AddWork

set_option autoImplicit false

/-! Exact deterministic call work in the established point/control model.
Native pointer setup, CALL/RET mechanics inside point callees and compiler
overheads are outside that model; twelve-word table copies are separate. -/
namespace Cryptopals.P256ScalarWork

def iterations : Nat → Nat → Nat
  | 0, _ => 0
  | count + 1, index => if 4 < index then 1 + iterations count (index - 5) else 0

theorem loop_count (count index : Nat) (within : index = 5 * count + 4) : iterations count index = count := by
  induction count generalizing index with
  | zero => rfl
  | succ count ih =>
      have running : 4 < index := by omega
      rw [iterations, ite_eq_left running, ih _ (by omega)]
      omega

theorem complete_call_counts :
    iterations 50 254 = 50 ∧ 5 * (iterations 50 254 + 1) = 255 ∧
      iterations 50 254 + 1 = 51 ∧ 2 * (iterations 50 254 + 1) = 102 ∧
      1 + (iterations 50 254 + 1) = 52 := by decide

theorem full_point_counts : 8 + 255 = 263 ∧ 7 + 51 = 58 ∧ 16 * 12 = 192 := by decide

def instructionBudget : Nat :=
  263 * 1426 + 58 * 2677 + 52 * 407 + 51 * 24 + 102 * 44

theorem exact_instruction_budget : instructionBudget = 557180 := by decide

theorem source_control_sizes : P256StandaloneNegProgram.program.length = 24 ∧ P256MoveProgram.program.length = 44 := ⟨rfl, rfl⟩

end Cryptopals.P256ScalarWork
