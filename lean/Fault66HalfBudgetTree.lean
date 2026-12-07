import Fault66VariableChoiceComposition
import Fault66HalfBudgetNumerics

set_option autoImplicit false

/-! The sharper numerical budget applies to every adaptive finite choice
tree with the previously proved per-history hazard. -/
namespace Cryptopals.Fault66HalfBudgetTree

theorem full_length_variable_choice_budget_129
    (choices : List Nat → Nat)
    (continues : List Nat → Nat → Bool)
    (positive : ∀ history, 0 < choices history)
    (hazard : ∀ history,
      4097 * Cryptopals.Fault66VariableChoiceComposition.badChoices
        choices continues history ≤ 4096 * choices history) :
    123 * Cryptopals.Fault66VariableChoiceComposition.failureMass
      choices continues
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage [] ≤
        (1 : ℚ) / 2 ^ 129 := by
  let attempts := Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
  have tree := Cryptopals.Fault66VariableChoiceComposition.variable_choice_failure_bound
    choices continues positive hazard attempts []
  have numeric := Cryptopals.Fault66HalfBudgetNumerics.conditional_4097_budget_129
  unfold Cryptopals.Reliability.MeetsUnionBound at numeric
  have numericQ :
      (123 : ℚ) * (4096 : ℚ) ^ attempts * (2 : ℚ) ^ 129 ≤
        (4097 : ℚ) ^ attempts := by
    exact_mod_cast numeric
  have denPositive : (0 : ℚ) < (4097 : ℚ) ^ attempts := by positivity
  have twoPositive : (0 : ℚ) < (2 : ℚ) ^ 129 := by positivity
  have scaled :
      (123 : ℚ) * ((4096 : ℚ) / 4097) ^ attempts ≤
        (1 : ℚ) / 2 ^ 129 := by
    apply (le_div_iff₀ twoPositive).2
    calc
      (123 : ℚ) * ((4096 : ℚ) / 4097) ^ attempts * 2 ^ 129 =
          ((123 : ℚ) * 4096 ^ attempts * 2 ^ 129) /
            4097 ^ attempts := by rw [div_pow]; ring
      _ ≤ 1 := (div_le_iff₀ denPositive).2 (by simpa using numericQ)
  exact (mul_le_mul_of_nonneg_left tree (by norm_num)).trans scaled

end Cryptopals.Fault66HalfBudgetTree
