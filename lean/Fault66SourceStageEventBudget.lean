import Fault66ReachedHistoryLaw
import Fault66HalfBudgetSource
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Promote the source-shaped ideal mass bound to a real exhaustion-event
bound for 123 possibly different stages. Each stage has its own adaptive
frames and reached-history events; the uniform-share premise is explicit. -/
namespace Cryptopals.Fault66SourceStageEventBudget

open MeasureTheory
open Cryptopals.Fault66ReachedHistoryLaw
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66AbstractTrialTree

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

def stageFailure {Ω : Type*} (frames : List Nat → SourceFrame)
    (reached : List Nat → Set Ω) : Set Ω :=
  continuedFailure (choiceCount (sourceTrials frames))
    (Cryptopals.Fault66AbstractTrialTree.continues (sourceTrials frames))
    reached attempts []

theorem one_stage_at_most_allocated_share
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (frames : List Nat → SourceFrame)
    (reached : List Nat → Set Ω)
    (law : ∀ history
      (choice : Fin (choiceCount (sourceTrials frames) history)),
      P.real (reached (history ++ [choice.val])) ≤
        P.real (reached history) /
          (choiceCount (sourceTrials frames) history : ℝ)) :
    P.real (stageFailure frames reached) ≤
      (1 : ℝ) / (123 * 2 ^ 129) := by
  have eventBound := continued_failure_le_mass P
    (choiceCount (sourceTrials frames))
    (Cryptopals.Fault66AbstractTrialTree.continues (sourceTrials frames))
    reached law attempts []
  have rootLe : P.real (reached []) ≤ (1 : ℝ) := by
    calc
      P.real (reached []) ≤ P.real Set.univ :=
        measureReal_mono (Set.subset_univ _)
      _ = 1 := by simp
  have massNonneg :
      (0 : ℝ) ≤
        (↑(Cryptopals.Fault66VariableChoiceComposition.failureMass
          (choiceCount (sourceTrials frames))
          (Cryptopals.Fault66AbstractTrialTree.continues (sourceTrials frames))
          attempts []) : ℝ) :=
    Rat.cast_nonneg.mpr (failure_mass_nonneg _ _ attempts [])
  have massBound :=
    Cryptopals.Fault66HalfBudgetSource.full_length_source_ideal_budget_129
      frames
  have massBoundReal :
      (123 : ℝ) *
        (↑(Cryptopals.Fault66VariableChoiceComposition.failureMass
          (choiceCount (sourceTrials frames))
          (Cryptopals.Fault66AbstractTrialTree.continues (sourceTrials frames))
          attempts []) : ℝ) ≤ (1 : ℝ) / 2 ^ 129 := by
    simpa using (Rat.cast_le (K := ℝ)).mpr massBound
  change P.real (stageFailure frames reached) ≤ _
  have capped := mul_le_mul_of_nonneg_right rootLe massNonneg
  have allocation :
      (↑(Cryptopals.Fault66VariableChoiceComposition.failureMass
        (choiceCount (sourceTrials frames))
        (Cryptopals.Fault66AbstractTrialTree.continues (sourceTrials frames))
        attempts []) : ℝ) ≤ (1 : ℝ) / (123 * 2 ^ 129) := by
    nlinarith [massBoundReal]
  exact eventBound.trans (capped.trans (by simpa using allocation))

theorem all_stage_exhaustions_at_most_half
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (frames : Fin 123 → List Nat → SourceFrame)
    (reached : Fin 123 → List Nat → Set Ω)
    (law : ∀ stage history
      (choice : Fin (choiceCount (sourceTrials (frames stage)) history)),
      P.real (reached stage (history ++ [choice.val])) ≤
        P.real (reached stage history) /
          (choiceCount (sourceTrials (frames stage)) history : ℝ)) :
    P.real (⋃ stage : Fin 123, stageFailure (frames stage)
      (reached stage)) ≤ (1 : ℝ) / 2 ^ 129 := by
  calc
    P.real (⋃ stage : Fin 123, stageFailure (frames stage)
        (reached stage)) ≤
      ∑ stage : Fin 123, P.real (stageFailure (frames stage)
        (reached stage)) := measureReal_iUnion_fintype_le _
    _ ≤ ∑ _stage : Fin 123, (1 : ℝ) / (123 * 2 ^ 129) := by
      apply Finset.sum_le_sum
      intro stage _
      exact one_stage_at_most_allocated_share P (frames stage)
        (reached stage) (law stage)
    _ = (1 : ℝ) / 2 ^ 129 := by
      simp
      ring

end Cryptopals.Fault66SourceStageEventBudget
