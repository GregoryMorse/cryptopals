import Fault66AdaptiveHazardBudget
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Compose a per-history conditional `4096/4097` failure bound over the
adaptive candidate tree. The choices have one fixed finite cardinality;
history may change which choices continue. This closes the probability
induction independently of deterministic SHA-256 or host source mapping. -/
namespace Cryptopals.Fault66AdaptiveComposition

open Cryptopals.Fault66RebudgetedFullWidth

def badChoices (choices : Nat)
    (continues : List (Fin choices) → Fin choices → Bool)
    (history : List (Fin choices)) : Nat :=
  ((Finset.univ : Finset (Fin choices)).filter
    (fun choice => continues history choice = true)).card

theorem adaptive_weighted_failure_bound (choices : Nat)
    (continues : List (Fin choices) → Fin choices → Bool)
    (hazard : ∀ history,
      4097 * badChoices choices continues history ≤ 4096 * choices) :
    ∀ attempts history,
      4097 ^ attempts *
        adaptiveFailureCount choices continues attempts history ≤
      4096 ^ attempts * choices ^ attempts := by
  intro attempts
  induction attempts with
  | zero =>
    intro history
    simp [adaptiveFailureCount]
  | succ previous ih =>
    intro history
    let bad := badChoices choices continues history
    have summed :
        4097 ^ previous *
          (∑ choice : Fin choices,
            if continues history choice then
              adaptiveFailureCount choices continues previous
                (history ++ [choice]) else 0) ≤
          bad * (4096 ^ previous * choices ^ previous) := by
      calc
        _ = ∑ choice : Fin choices,
              4097 ^ previous *
                (if continues history choice then
                  adaptiveFailureCount choices continues previous
                    (history ++ [choice]) else 0) := by
              rw [Finset.mul_sum]
        _ ≤ ∑ choice : Fin choices,
              if continues history choice then
                4096 ^ previous * choices ^ previous else 0 := by
              apply Finset.sum_le_sum
              intro choice _
              split
              · exact ih (history ++ [choice])
              · simp
        _ = bad * (4096 ^ previous * choices ^ previous) := by
              simp [bad, badChoices, Finset.sum_ite]
    have weighted := Nat.mul_le_mul_left 4097 summed
    have stepped := Nat.mul_le_mul_right
      (4096 ^ previous * choices ^ previous) (hazard history)
    calc
      4097 ^ (previous + 1) *
          adaptiveFailureCount choices continues (previous + 1) history =
        4097 * (4097 ^ previous *
          (∑ choice : Fin choices,
            if continues history choice then
              adaptiveFailureCount choices continues previous
                (history ++ [choice]) else 0)) := by
          simp only [pow_succ, adaptiveFailureCount]
          ring
      _ ≤ 4097 * (bad * (4096 ^ previous * choices ^ previous)) := weighted
      _ = (4097 * bad) * (4096 ^ previous * choices ^ previous) := by ring
      _ ≤ (4096 * choices) * (4096 ^ previous * choices ^ previous) := stepped
      _ = 4096 ^ (previous + 1) * choices ^ (previous + 1) := by
        rw [pow_succ]
        ring

theorem adaptive_weighted_budget_at (attempts choices : Nat)
    (continues : List (Fin choices) → Fin choices → Bool)
    (hazard : ∀ history,
      4097 * badChoices choices continues history ≤ 4096 * choices)
    (numeric : Cryptopals.Reliability.MeetsUnionBound
      123 4096 4097 attempts 128) :
    123 * adaptiveFailureCount choices continues
        attempts [] * 2 ^ 128 ≤ choices ^ attempts := by
  unfold Cryptopals.Reliability.MeetsUnionBound at numeric
  have tree := adaptive_weighted_failure_bound choices continues hazard
    attempts []
  have combined :
      (123 * adaptiveFailureCount choices continues attempts [] *
        2 ^ 128) * 4096 ^ attempts ≤
        (choices ^ attempts) * 4096 ^ attempts := by
    calc
      _ = (123 * 4096 ^ attempts * 2 ^ 128) *
          adaptiveFailureCount choices continues attempts [] := by ring
      _ ≤ (4097 ^ attempts) *
          adaptiveFailureCount choices continues attempts [] :=
        Nat.mul_le_mul_right _ numeric
      _ ≤ 4096 ^ attempts * choices ^ attempts := tree
      _ = (choices ^ attempts) * 4096 ^ attempts := by ring
  exact le_of_mul_le_mul_right combined (by positivity)

theorem full_length_adaptive_weighted_budget (choices : Nat)
    (continues : List (Fin choices) → Fin choices → Bool)
    (hazard : ∀ history,
      4097 * badChoices choices continues history ≤ 4096 * choices) :
    123 * adaptiveFailureCount choices continues
        attemptsPerStage [] * 2 ^ 128 ≤ choices ^ attemptsPerStage := by
  apply adaptive_weighted_budget_at attemptsPerStage choices continues hazard
  exact Cryptopals.Fault66AdaptiveHazardBudget.conditional_4097_budget

end Cryptopals.Fault66AdaptiveComposition
