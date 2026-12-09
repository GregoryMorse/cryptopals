import Fault66StateRestrictedPrefix
import Fault66FinitePriorPartition
import Fault66PriorStateStageBudget

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The adaptive route: prior states have stage-dependent finite types and
the source frame may vary with the observed prior transcript. -/
namespace Cryptopals.Fault66StateDependentHostResult

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectStageEvent
open Cryptopals.Fault66DirectWeightedStageEvent
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66FinitePriorPartition
open Cryptopals.Fault66PriorStateStageBudget
open Cryptopals.Fault66StateRestrictedPrefix
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal

private abbrev attempts := Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests := Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (1 * (2 * 2 ^ 124))

theorem state_dependent_failure_of_prefix_source
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    [∀ stage : Fin 123, MeasurableSpace (PriorTraceState stage)]
    [∀ stage : Fin 123, MeasurableSingletonClass (PriorTraceState stage)]
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (observable : ∀ stage, Measurable (observed stage))
    (live : Set Ω) (liveMeasurable : MeasurableSet live)
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (trace : Ω → Fin 123 → List Nat)
    (measurableChildren : ∀ stage state history,
      ∀ choice : Fin (choices (frames stage state) history),
      MeasurableSet (prefixEvent (fun run => trace run stage)
        (history ++ [choice.val])))
    (goodTotal : ∀ stage state history, history.length < attempts →
      P.real (statePrefix (live ∩ stateEvent stage (observed stage) state)
        (fun run => trace run stage) history) / 4097 ≤
        ∑ choice : Fin (choices (frames stage state) history),
          if keep (frames stage state) history choice.val then 0 else
            P.real (statePrefix (live ∩ stateEvent stage (observed stage) state)
              (fun run => trace run stage)
              (history ++ [choice.val])))
    (draws : Fin requests → Ω → RawTable)
    (drawLaw : ∀ index, HasLaw (draws index)
      (uniformOn (Set.univ : Set RawTable)) P)
    (wrongOrMissing : Set Ω)
    (coverage : wrongOrMissing ⊆
      (⋃ stage : Fin 123,
        ⋃ state : PriorTraceState stage,
          stageFailure (frames stage state)
            (statePrefix (live ∩ stateEvent stage (observed stage) state)
              (fun run => trace run stage))) ∪
        samplerExhaustion draws) :
    P.real wrongOrMissing ≤ (1 : ℝ) / 2 ^ 128 := by
  let reached : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → Set Ω :=
    fun stage state history =>
      statePrefix (live ∩ stateEvent stage (observed stage) state)
        (fun run => trace run stage) history
  have rootInState : ∀ stage state,
      reached stage state [] ⊆ stateEvent stage (observed stage) state := by
    intro stage state
    exact Set.Subset.trans Set.inter_subset_left Set.inter_subset_right
  have law : ∀ stage state,
      WeightedLaw P (frames stage state) (reached stage state) := by
    intro stage state
    exact state_prefix_weighted_of_good_total P
      (live ∩ stateEvent stage (observed stage) state)
      (liveMeasurable.inter
        (observable stage (measurableSet_singleton state)))
      (frames stage state) (fun run => trace run stage)
      (measurableChildren stage state) (goodTotal stage state)
  exact partitioned_wrong_or_missing_at_most_target P PriorTraceState
    (fun stage => stateEvent stage (observed stage))
    (fun stage => state_events_disjoint stage (observed stage))
    (fun stage state => observable stage (measurableSet_singleton state))
    frames reached rootInState law draws drawLaw wrongOrMissing coverage

end Cryptopals.Fault66StateDependentHostResult
