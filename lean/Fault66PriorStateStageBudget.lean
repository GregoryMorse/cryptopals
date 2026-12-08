import Fault66DirectTotalEvent
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic.NormNum

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 100000
set_option exponentiation.threshold 500000

/-! Earlier stages leave a random transcript. Partition the sample space
by that finite prior state, prove the weighted continuation bound inside
each state, and sum the state masses. The rate is unchanged. -/
namespace Cryptopals.Fault66PriorStateStageBudget

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectStageEvent
open Cryptopals.Fault66DirectWeightedStageEvent
open Cryptopals.Fault66SourceTrialBridge

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem partitioned_stage_failure_le
    {Ω PriorState : Type*} [MeasurableSpace Ω]
    [Fintype PriorState]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (stateEvent : PriorState → Set Ω)
    (stateDisjoint : Pairwise (fun first second =>
      Disjoint (stateEvent first) (stateEvent second)))
    (stateMeasurable : ∀ state, MeasurableSet (stateEvent state))
    (frames : PriorState → List Nat → SourceFrame)
    (reached : PriorState → List Nat → Set Ω)
    (rootInState : ∀ state, reached state [] ⊆ stateEvent state)
    (law : ∀ state, WeightedLaw P (frames state) (reached state)) :
    P.real (⋃ state : PriorState,
      stageFailure (frames state) (reached state)) ≤
        ((4096 : ℝ) / 4097) ^ attempts := by
  classical
  have rootMass :
      (∑ state : PriorState, P.real (reached state [])) ≤ 1 := by
    calc
      (∑ state : PriorState, P.real (reached state [])) ≤
          ∑ state : PriorState, P.real (stateEvent state) := by
        apply Finset.sum_le_sum
        intro state _
        exact measureReal_mono (rootInState state)
      _ = P.real (⋃ state : PriorState, stateEvent state) :=
        (measureReal_iUnion_fintype stateDisjoint stateMeasurable).symm
      _ ≤ P.real Set.univ :=
        measureReal_mono (Set.subset_univ _)
      _ = 1 := by simp
  have each (state : PriorState) :
      P.real (stageFailure (frames state) (reached state)) ≤
        P.real (reached state []) *
          ((4096 : ℝ) / 4097) ^ attempts := by
    convert continued_failure_le_geometric P (frames state)
      (reached state) (law state) attempts [] (by simp) using 1 <;> rfl
  calc
    P.real (⋃ state : PriorState,
        stageFailure (frames state) (reached state)) ≤
      ∑ state : PriorState,
        P.real (stageFailure (frames state) (reached state)) :=
      measureReal_iUnion_fintype_le _
    _ ≤ ∑ state : PriorState,
        P.real (reached state []) *
          ((4096 : ℝ) / 4097) ^ attempts := by
      apply Finset.sum_le_sum
      intro state _
      exact each state
    _ = (∑ state : PriorState, P.real (reached state [])) *
          ((4096 : ℝ) / 4097) ^ attempts := by
      rw [Finset.sum_mul]
    _ ≤ 1 * ((4096 : ℝ) / 4097) ^ attempts :=
      mul_le_mul_of_nonneg_right rootMass (by positivity)
    _ = ((4096 : ℝ) / 4097) ^ attempts := by ring

private theorem numeric_half :
    (123 : ℝ) * ((4096 : ℝ) / 4097) ^ attempts ≤
      (1 : ℝ) / 2 ^ 129 := by
  have numeric :=
    Cryptopals.Fault66HalfBudgetNumerics.conditional_4097_budget_129
  unfold Cryptopals.Reliability.MeetsUnionBound at numeric
  have numericReal :
      (123 : ℝ) * 4096 ^ attempts * 2 ^ 129 ≤
        (4097 : ℝ) ^ attempts := by
    exact_mod_cast numeric
  have denPositive : (0 : ℝ) < (4097 : ℝ) ^ attempts := by positivity
  have twoPositive : (0 : ℝ) < (2 : ℝ) ^ 129 := by positivity
  apply (le_div_iff₀ twoPositive).2
  calc
    (123 : ℝ) * ((4096 : ℝ) / 4097) ^ attempts * 2 ^ 129 =
        ((123 : ℝ) * 4096 ^ attempts * 2 ^ 129) /
          4097 ^ attempts := by
      rw [div_pow]
      ring
    _ ≤ 1 := (div_le_iff₀ denPositive).2 (by simpa using numericReal)

theorem partitioned_all_stages_at_most_half
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (PriorState : Fin 123 → Type*)
    [∀ stage, Fintype (PriorState stage)]
    (stateEvent : ∀ stage, PriorState stage → Set Ω)
    (stateDisjoint : ∀ stage,
      Pairwise (fun first second : PriorState stage =>
        Disjoint (stateEvent stage first) (stateEvent stage second)))
    (stateMeasurable : ∀ stage state,
      MeasurableSet (stateEvent stage state))
    (frames : ∀ stage, PriorState stage → List Nat → SourceFrame)
    (reached : ∀ stage, PriorState stage → List Nat → Set Ω)
    (rootInState : ∀ stage state,
      reached stage state [] ⊆ stateEvent stage state)
    (law : ∀ stage state,
      WeightedLaw P (frames stage state) (reached stage state)) :
    P.real (⋃ stage : Fin 123,
      ⋃ state : PriorState stage,
        stageFailure (frames stage state) (reached stage state)) ≤
          (1 : ℝ) / 2 ^ 129 := by
  have each (stage : Fin 123) :
      P.real (⋃ state : PriorState stage,
        stageFailure (frames stage state) (reached stage state)) ≤
          ((4096 : ℝ) / 4097) ^ attempts :=
    partitioned_stage_failure_le P (stateEvent stage)
      (stateDisjoint stage) (stateMeasurable stage)
      (frames stage) (reached stage) (rootInState stage) (law stage)
  calc
    P.real (⋃ stage : Fin 123,
        ⋃ state : PriorState stage,
          stageFailure (frames stage state) (reached stage state)) ≤
      ∑ stage : Fin 123,
        P.real (⋃ state : PriorState stage,
          stageFailure (frames stage state) (reached stage state)) :=
      measureReal_iUnion_fintype_le _
    _ ≤ ∑ _stage : Fin 123,
        ((4096 : ℝ) / 4097) ^ attempts := by
      apply Finset.sum_le_sum
      intro stage _
      exact each stage
    _ = (123 : ℝ) * ((4096 : ℝ) / 4097) ^ attempts := by simp
    _ ≤ (1 : ℝ) / 2 ^ 129 := numeric_half

private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (1 * (2 * 2 ^ 124))

theorem partitioned_wrong_or_missing_at_most_target
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (PriorState : Fin 123 → Type*)
    [∀ stage, Fintype (PriorState stage)]
    (stateEvent : ∀ stage, PriorState stage → Set Ω)
    (stateDisjoint : ∀ stage,
      Pairwise (fun first second : PriorState stage =>
        Disjoint (stateEvent stage first) (stateEvent stage second)))
    (stateMeasurable : ∀ stage state,
      MeasurableSet (stateEvent stage state))
    (frames : ∀ stage, PriorState stage → List Nat → SourceFrame)
    (reached : ∀ stage, PriorState stage → List Nat → Set Ω)
    (rootInState : ∀ stage state,
      reached stage state [] ⊆ stateEvent stage state)
    (law : ∀ stage state,
      WeightedLaw P (frames stage state) (reached stage state))
    (draws : Fin requests → Ω → RawTable)
    (drawLaw : ∀ index, HasLaw (draws index)
      (uniformOn (Set.univ : Set RawTable)) P)
    (wrongOrMissing : Set Ω)
    (coverage : wrongOrMissing ⊆
      (⋃ stage : Fin 123,
        ⋃ state : PriorState stage,
          stageFailure (frames stage state) (reached stage state)) ∪
        Cryptopals.Fault66SourceEventTotal.samplerExhaustion draws) :
    P.real wrongOrMissing ≤ (1 : ℝ) / 2 ^ 128 := by
  have stages := partitioned_all_stages_at_most_half P PriorState
    stateEvent stateDisjoint stateMeasurable frames reached rootInState law
  have sampler :=
    Cryptopals.Fault66SamplerExhaustionBudget.all_uniform_raw_requests_exhaustion_at_most_half
      P draws drawLaw
  calc
    P.real wrongOrMissing ≤ P.real
      ((⋃ stage : Fin 123,
        ⋃ state : PriorState stage,
          stageFailure (frames stage state) (reached stage state)) ∪
        Cryptopals.Fault66SourceEventTotal.samplerExhaustion draws) :=
      measureReal_mono coverage
    _ ≤ P.real (⋃ stage : Fin 123,
          ⋃ state : PriorState stage,
            stageFailure (frames stage state) (reached stage state)) +
        P.real (Cryptopals.Fault66SourceEventTotal.samplerExhaustion draws) :=
      measureReal_union_le _ _
    _ ≤ (1 : ℝ) / 2 ^ 129 + (1 : ℝ) / 2 ^ 129 :=
      add_le_add stages sampler
    _ = (1 : ℝ) / 2 ^ 128 := by norm_num [pow_succ]

end Cryptopals.Fault66PriorStateStageBudget
