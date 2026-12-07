import Fault66AdaptiveComposition
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Conditional failure composition when the finite uniform choice space
changes with the reached history. The history contains natural-number choice
indices, so its type does not depend on the branching degree. This avoids a
fixed-size padding assumption for source-shaped challenge-66 trials. -/
namespace Cryptopals.Fault66VariableChoiceComposition

def badChoices (choices : List Nat → Nat)
    (continues : List Nat → Nat → Bool) (history : List Nat) : Nat :=
  ((Finset.univ : Finset (Fin (choices history))).filter
    (fun choice => continues history choice.val = true)).card

def failureMass (choices : List Nat → Nat)
    (continues : List Nat → Nat → Bool) : Nat → List Nat → ℚ
  | 0, _ => 1
  | attempts + 1, history =>
      (∑ choice : Fin (choices history),
        if continues history choice.val then
          failureMass choices continues attempts
            (history ++ [choice.val]) else 0) / choices history

theorem variable_choice_failure_bound
    (choices : List Nat → Nat)
    (continues : List Nat → Nat → Bool)
    (positive : ∀ history, 0 < choices history)
    (hazard : ∀ history,
      4097 * badChoices choices continues history ≤
        4096 * choices history) :
    ∀ attempts history,
      failureMass choices continues attempts history ≤
        ((4096 : ℚ) / 4097) ^ attempts := by
  intro attempts
  induction attempts with
  | zero =>
      intro history
      simp [failureMass]
  | succ previous ih =>
      intro history
      let bound : ℚ := ((4096 : ℚ) / 4097) ^ previous
      have sumBound :
          (∑ choice : Fin (choices history),
            if continues history choice.val then
              failureMass choices continues previous
                (history ++ [choice.val]) else 0) ≤
            (badChoices choices continues history : ℚ) * bound := by
        calc
          _ ≤ ∑ choice : Fin (choices history),
                if continues history choice.val then bound else 0 := by
              apply Finset.sum_le_sum
              intro choice _
              split
              · exact ih (history ++ [choice.val])
              · exact le_refl _
          _ = (badChoices choices continues history : ℚ) * bound := by
              simp [badChoices, Finset.sum_ite]
      have positiveQ : (0 : ℚ) < choices history := by
        exact_mod_cast positive history
      have ratio :
          (badChoices choices continues history : ℚ) /
              choices history ≤ (4096 : ℚ) / 4097 := by
        apply (div_le_div_iff₀ positiveQ (by norm_num : (0 : ℚ) < 4097)).2
        have reordered : badChoices choices continues history * 4097 ≤
            4096 * choices history := by
          nlinarith [hazard history]
        exact_mod_cast reordered
      have boundNonneg : 0 ≤ bound := by
        dsimp [bound]
        positivity
      calc
        failureMass choices continues (previous + 1) history =
            (∑ choice : Fin (choices history),
              if continues history choice.val then
                failureMass choices continues previous
                  (history ++ [choice.val]) else 0) / choices history := rfl
        _ ≤ ((badChoices choices continues history : ℚ) * bound) /
              choices history := div_le_div_of_nonneg_right sumBound positiveQ.le
        _ = ((badChoices choices continues history : ℚ) /
              choices history) * bound := by ring
        _ ≤ ((4096 : ℚ) / 4097) * bound :=
              mul_le_mul_of_nonneg_right ratio boundNonneg
        _ = ((4096 : ℚ) / 4097) ^ (previous + 1) := by
              simp only [bound, pow_succ]
              ring

theorem full_length_variable_choice_budget
    (choices : List Nat → Nat)
    (continues : List Nat → Nat → Bool)
    (positive : ∀ history, 0 < choices history)
    (hazard : ∀ history,
      4097 * badChoices choices continues history ≤
        4096 * choices history) :
    123 * failureMass choices continues
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage [] ≤
      (1 : ℚ) / 2 ^ 128 := by
  let attempts := Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
  have tree := variable_choice_failure_bound choices continues positive
    hazard attempts []
  have numeric := Cryptopals.Fault66AdaptiveHazardBudget.conditional_4097_budget
  unfold Cryptopals.Reliability.MeetsUnionBound at numeric
  have numericQ :
      (123 : ℚ) * (4096 : ℚ) ^ attempts * (2 : ℚ) ^ 128 ≤
        (4097 : ℚ) ^ attempts := by
    exact_mod_cast numeric
  have denPositive : (0 : ℚ) < (4097 : ℚ) ^ attempts := by positivity
  have twoPositive : (0 : ℚ) < (2 : ℚ) ^ 128 := by positivity
  have scaled :
      (123 : ℚ) * ((4096 : ℚ) / 4097) ^ attempts ≤
        (1 : ℚ) / 2 ^ 128 := by
    apply (le_div_iff₀ twoPositive).2
    calc
      (123 : ℚ) * ((4096 : ℚ) / 4097) ^ attempts * 2 ^ 128 =
          ((123 : ℚ) * 4096 ^ attempts * 2 ^ 128) /
            4097 ^ attempts := by rw [div_pow]; ring
      _ ≤ 1 := (div_le_iff₀ denPositive).2 (by simpa using numericQ)
  exact (mul_le_mul_of_nonneg_left tree (by norm_num)).trans scaled

end Cryptopals.Fault66VariableChoiceComposition
