import Mathlib.Tactic
import Reliability

set_option autoImplicit false

/-! A finite uniform-choice model for adaptive fault-probe searches. The
continuation predicate may depend on the entire observed history, so the
bound does not silently assume a fixed success set across trials. -/
namespace Cryptopals.Fault66HazardTree

set_option maxRecDepth 10000
set_option exponentiation.threshold 100000

def failureCount (continues : List (Fin 512) → Fin 512 → Bool) :
    Nat → List (Fin 512) → Nat
  | 0, _ => 1
  | attempts + 1, history =>
      ∑ choice : Fin 512,
        if continues history choice then
          failureCount continues attempts (history ++ [choice]) else 0

theorem uniform_path_count (attempts : Nat) :
    Fintype.card (Fin attempts → Fin 512) = 512 ^ attempts := by
  simp

/-- At most 511 of 512 equally likely outcomes can continue a failed scan at
each adaptive history, so at most 511^n complete paths fail after n trials. -/
theorem failure_count_le
    (continues : List (Fin 512) → Fin 512 → Bool)
    (hazard : ∀ history,
      ((Finset.univ : Finset (Fin 512)).filter
        (fun choice => continues history choice = true)).card <= 511) :
    ∀ attempts history,
      failureCount continues attempts history <= 511 ^ attempts := by
  intro attempts
  induction attempts with
  | zero =>
      intro history
      simp [failureCount]
  | succ previous ih =>
      intro history
      change (∑ choice : Fin 512,
        if continues history choice then
          failureCount continues previous (history ++ [choice]) else 0) <=
        511 ^ (previous + 1)
      calc
        _ <= ∑ choice : Fin 512,
            if continues history choice then 511 ^ previous else 0 := by
          apply Finset.sum_le_sum
          intro choice _
          split
          · exact ih (history ++ [choice])
          · exact le_refl 0
        _ = ((Finset.univ : Finset (Fin 512)).filter
              (fun choice => continues history choice = true)).card *
                511 ^ previous := by
          simp [Finset.sum_ite]
        _ <= 511 * 511 ^ previous :=
          Nat.mul_le_mul_right _ (hazard history)
        _ = 511 ^ (previous + 1) := by rw [pow_succ, mul_comm]

/-- The prior numerical certificate applies to the adaptive tree once the
per-history hazard premise is provided. -/
theorem thirty_stages_uniform_tree_budget
    (continues : List (Fin 512) → Fin 512 → Bool)
    (hazard : ∀ history,
      ((Finset.univ : Finset (Fin 512)).filter
        (fun choice => continues history choice = true)).card <= 511) :
    30 * failureCount continues (512 * 133) [] * 2 ^ 128 <=
      512 ^ (512 * 133) := by
  have count := failure_count_le continues hazard (512 * 133) []
  have weighted := Nat.mul_le_mul_left 30 count
  have scaled := Nat.mul_le_mul_right (2 ^ 128) weighted
  exact scaled.trans Cryptopals.Reliability.fault66_conditional_search_budget

end Cryptopals.Fault66HazardTree
