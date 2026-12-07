import Fault66DirectStageEvent
import Fault66HalfBudgetNumerics

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 100000
set_option exponentiation.threshold 500000

/-! A weaker, source-suitable reached-history law. It bounds the *sum* of
continuing child masses, allowing a child that repeats a previously queried
point pair to have a nonuniform conditional law. The per-history weighted
law itself remains to be derived from a source model. -/
namespace Cryptopals.Fault66DirectWeightedStageEvent

open MeasureTheory
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectStageEvent
open Cryptopals.Fault66ReachedHistoryLaw
open Cryptopals.Fault66SourceTrialBridge

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

private noncomputable def rate : ℝ := (4096 : ℝ) / 4097

private theorem rate_nonneg : (0 : ℝ) ≤ rate := by
  unfold rate
  positivity

def WeightedLaw {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) (frames : List Nat → SourceFrame)
    (reached : List Nat → Set Ω) : Prop :=
  ∀ history, history.length < attempts →
    (∑ choice : Fin (choices frames history),
      if keep frames history choice.val then
        P.real (reached (history ++ [choice.val])) else 0) ≤
      rate * P.real (reached history)

theorem continued_failure_le_geometric
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) (frames : List Nat → SourceFrame)
    (reached : List Nat → Set Ω)
    (law : WeightedLaw P frames reached)
    (n : Nat) : ∀ history, history.length + n ≤ attempts →
    P.real (continuedFailure (choices frames) (keep frames)
      reached n history) ≤
      P.real (reached history) * rate ^ n := by
  induction n with
  | zero =>
      intro history _
      simp [continuedFailure]
  | succ previous ih =>
      intro history budget
      have here : history.length < attempts := by omega
      let branch : Fin (choices frames history) → Set Ω := fun choice =>
        if keep frames history choice.val then
          continuedFailure (choices frames) (keep frames) reached previous
            (history ++ [choice.val])
        else ∅
      have child (choice : Fin (choices frames history)) :
          P.real (branch choice) ≤
            if keep frames history choice.val then
              P.real (reached (history ++ [choice.val])) * rate ^ previous
            else 0 := by
        by_cases active : keep frames history choice.val = true
        · simpa only [branch, active, ite_true] using
            ih (history ++ [choice.val]) (by simp; omega)
        · simp [branch, active]
      calc
        P.real (continuedFailure (choices frames) (keep frames)
            reached (previous + 1) history) =
            P.real (⋃ choice, branch choice) := rfl
        _ ≤ ∑ choice, P.real (branch choice) :=
          measureReal_iUnion_fintype_le _
        _ ≤ ∑ choice : Fin (choices frames history),
            if keep frames history choice.val then
              P.real (reached (history ++ [choice.val])) * rate ^ previous
            else 0 := by
          apply Finset.sum_le_sum
          intro choice _
          exact child choice
        _ = (∑ choice : Fin (choices frames history),
              if keep frames history choice.val then
                P.real (reached (history ++ [choice.val])) else 0) *
              rate ^ previous := by
          rw [Finset.sum_mul]
          apply Finset.sum_congr rfl
          intro choice _
          split_ifs <;> simp
        _ ≤ (rate * P.real (reached history)) * rate ^ previous :=
          mul_le_mul_of_nonneg_right (law history here)
            (pow_nonneg rate_nonneg _)
        _ = P.real (reached history) * rate ^ (previous + 1) := by
          rw [pow_succ]
          ring

private theorem numeric_half :
    (123 : ℝ) * rate ^ attempts ≤ (1 : ℝ) / 2 ^ 129 := by
  have numeric := Cryptopals.Fault66HalfBudgetNumerics.conditional_4097_budget_129
  unfold Cryptopals.Reliability.MeetsUnionBound at numeric
  have numericReal :
      (123 : ℝ) * (4096 : ℝ) ^ attempts * (2 : ℝ) ^ 129 ≤
        (4097 : ℝ) ^ attempts := by
    exact_mod_cast numeric
  have denPositive : (0 : ℝ) < (4097 : ℝ) ^ attempts := by positivity
  have twoPositive : (0 : ℝ) < (2 : ℝ) ^ 129 := by positivity
  apply (le_div_iff₀ twoPositive).2
  calc
    (123 : ℝ) * rate ^ attempts * 2 ^ 129 =
        ((123 : ℝ) * 4096 ^ attempts * 2 ^ 129) /
          4097 ^ attempts := by
      rw [rate, div_pow]
      ring
    _ ≤ 1 := (div_le_iff₀ denPositive).2 (by simpa using numericReal)

theorem all_stage_exhaustions_at_most_half
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (frames : Fin 123 → List Nat → SourceFrame)
    (reached : Fin 123 → List Nat → Set Ω)
    (law : ∀ stage, WeightedLaw P (frames stage) (reached stage)) :
    P.real (⋃ stage : Fin 123, stageFailure (frames stage)
      (reached stage)) ≤ (1 : ℝ) / 2 ^ 129 := by
  have each (stage : Fin 123) :
      P.real (stageFailure (frames stage) (reached stage)) ≤
        rate ^ attempts := by
    have bound := continued_failure_le_geometric
      P (frames stage) (reached stage) (law stage) attempts [] (by simp)
    have root : P.real (reached stage []) ≤ (1 : ℝ) := by
      calc
        P.real (reached stage []) ≤ P.real Set.univ :=
          measureReal_mono (Set.subset_univ _)
        _ = 1 := by simp
    exact bound.trans (by
      simpa using mul_le_mul_of_nonneg_right root
        (pow_nonneg rate_nonneg _))
  calc
    P.real (⋃ stage : Fin 123, stageFailure (frames stage)
        (reached stage)) ≤
        ∑ stage : Fin 123, P.real (stageFailure (frames stage)
          (reached stage)) := measureReal_iUnion_fintype_le _
    _ ≤ ∑ _stage : Fin 123, rate ^ attempts := by
      apply Finset.sum_le_sum
      intro stage _
      exact each stage
    _ = (123 : ℝ) * rate ^ attempts := by simp
    _ ≤ (1 : ℝ) / 2 ^ 129 := numeric_half

end Cryptopals.Fault66DirectWeightedStageEvent
