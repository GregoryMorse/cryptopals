import Mathlib.Data.List.Basic
import Mathlib.Data.Nat.Basic

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionPaperErrata

/-- A finite-table counterexample to reversing a state-dependent chain.
The symbols are abstract blocks: no hash-library or fixture claim is used. -/
def stepCode : Nat → Nat → Nat
  | 0, 0 => 10
  | 0, 1 => 1
  | 10, 2 => 1
  | 1, 0 => 11
  | 11, 0 => 12
  | 12, 4 => 2
  | 1, 3 => 2
  | state, block => 100 + state + block

def compress (state block : Fin 256) : Fin 256 :=
  ⟨stepCode state.val block.val % 256, Nat.mod_lt _ (by decide)⟩

def iterate (initial : Fin 256) (blocks : List (Fin 256)) : Fin 256 := blocks.foldl compress initial

theorem first_generated_pair : iterate 0 [1] = 1 ∧ iterate 0 [0, 2] = 1 := by decide +kernel

theorem second_generated_pair : iterate 1 [3] = 2 ∧ iterate 1 [0, 0, 4] = 2 := by decide +kernel

theorem chronological_choices :
    iterate 0 [1, 3] = 2 ∧ iterate 0 [0, 2, 3] = 2 ∧
      iterate 0 [1, 0, 0, 4] = 2 ∧ iterate 0 [0, 2, 0, 0, 4] = 2 := by decide +kernel

/-- For k=2, L=3 the printed reversed storage and low-first bit selector
choose the second generated long fragment and the first short fragment. -/
theorem printed_length_counterexample :
    (([0, 0, 4] : List (Fin 256)) ++ [1]).length = 4 ∧
      (([0, 0, 4] : List (Fin 256)) ++ [1]).length ≠ 3 := by decide +kernel

theorem reversed_chain_counterexample : iterate 0 [3, 1] = 204 ∧ iterate 0 [3, 1] ≠ 2 := by decide +kernel

theorem reversed_choices_not_colliding : iterate 0 [3, 1] ≠ iterate 0 [0, 0, 4, 1] := by decide +kernel

/-- Store each pair in construction order and keep low-first bits: the
same requested length then selects a correctly chained message. -/
theorem corrected_low_first_example :
    (([0, 2] : List (Fin 256)) ++ [3]).length = 3 ∧ iterate 0 ([0, 2] ++ [3]) = 2 := by decide +kernel

/-- This length mismatch is general, not peculiar to the small table. -/
theorem reversed_low_bit_length_mismatch (levels : Nat) (atLeastTwo : 2 ≤ levels) :
    (1 + 2 ^ (levels - 1)) + (levels - 1) ≠ levels + 1 := by
  have power : 2 ≤ 2 ^ (levels - 1) := by
    calc
      2 = 2 ^ 1 := rfl
      _ ≤ _ := Nat.pow_le_pow_right (by decide) (by omega)
  omega

theorem zero_based_bridge_length_loss (targetLength index : Nat)
    (positive : 0 < index) (within : index < targetLength) :
    (index - 1) + 1 + (targetLength - (index + 1)) = targetLength - 1 := by omega

theorem corrected_zero_based_bridge_length (targetLength index : Nat)
    (within : index < targetLength) :
    index + 1 + (targetLength - (index + 1)) = targetLength := by omega

theorem corrected_processed_count_bridge_length (targetLength processed : Nat)
    (positive : 0 < processed) (within : processed ≤ targetLength) :
    (processed - 1) + 1 + (targetLength - processed) = targetLength := by omega

end Cryptopals.CollisionPaperErrata
