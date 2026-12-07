import Fault66SourceTrialBridge
import Fault66HalfBudgetTree

set_option autoImplicit false

/-! The source-shaped ideal trial family consumes at most half the target
failure budget, leaving room for a bounded scalar sampler. -/
namespace Cryptopals.Fault66HalfBudgetSource

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66AbstractTrialTree

theorem full_length_source_ideal_budget_129
    (frames : List Nat → SourceFrame) :
    123 * Cryptopals.Fault66VariableChoiceComposition.failureMass
      (choiceCount (sourceTrials frames))
      (Cryptopals.Fault66AbstractTrialTree.continues (sourceTrials frames))
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage [] ≤
        (1 : ℚ) / 2 ^ 129 := by
  exact Cryptopals.Fault66HalfBudgetTree.full_length_variable_choice_budget_129
    (choiceCount (sourceTrials frames))
    (Cryptopals.Fault66AbstractTrialTree.continues (sourceTrials frames))
    (fun history => (sourceTrials frames history).positive)
    (reached_history_hazard (sourceTrials frames))

end Cryptopals.Fault66HalfBudgetSource
