import Fault66StateRestrictedGoodMass
import Fault66StateDependentHostResult

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Correct adaptive conditional result from counted finite-source events.
Frames depend on earlier observed transcripts. The source certificate states
the distribution of those events, not the desired continuation inequality. -/
namespace Cryptopals.Fault66StateDependentSourceResult

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectStageEvent
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66MeasuredPrefixBridge
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66FinitePriorPartition
open Cryptopals.Fault66StateRestrictedPrefix
open Cryptopals.Fault66StateRestrictedGoodMass
open Cryptopals.Fault66StateDependentHostResult
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal

private abbrev attempts := Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests := Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (1 * (2 * 2 ^ 124))

structure CountedSourceLaw
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (live : Set Ω)
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (trace : Ω → Fin 123 → List Nat) where
  countedGood : ∀ stage, PriorTraceState stage → List Nat → Set Ω
  total : ∀ stage, PriorTraceState stage → List Nat → Nat
  goodCount : ∀ stage, PriorTraceState stage → List Nat → Nat
  totalPositive : ∀ stage state history,
    0 < total stage state history
  countBound : ∀ stage state history,
    total stage state history ≤ 4097 * goodCount stage state history
  goodToChild : ∀ stage state history,
    history.length < attempts →
    countedGood stage state history ⊆
      (live ∩ stateEvent stage (observed stage) state) ∩
        goodPrefix (fun run => trace run stage) history
          (fun choice : Fin (choices (frames stage state) history) =>
            keep (frames stage state) history choice.val)
  sourceLaw : ∀ stage state history,
    P.real (countedGood stage state history) =
      P.real (statePrefix (live ∩ stateEvent stage (observed stage) state)
        (fun run => trace run stage) history) *
        ((goodCount stage state history : ℝ) /
          total stage state history)

theorem counted_source_good_total
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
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
    (source : CountedSourceLaw P live observed frames trace) :
    ∀ stage state history, history.length < attempts →
      P.real (statePrefix (live ∩ stateEvent stage (observed stage) state)
        (fun run => trace run stage) history) / 4097 ≤
        ∑ choice : Fin (choices (frames stage state) history),
          if keep (frames stage state) history choice.val then 0 else
            P.real (statePrefix (live ∩ stateEvent stage (observed stage) state)
              (fun run => trace run stage)
              (history ++ [choice.val])) := by
  intro stage state history short
  exact state_counted_good_implies_total P
    (live ∩ stateEvent stage (observed stage) state)
    (liveMeasurable.inter
      (observable stage (measurableSet_singleton state)))
    (fun run => trace run stage) history
    (fun choice : Fin (choices (frames stage state) history) =>
      keep (frames stage state) history choice.val)
    (measurableChildren stage state history)
    (source.countedGood stage state history)
    (source.goodToChild stage state history short)
    (source.total stage state history)
    (source.goodCount stage state history)
    (source.totalPositive stage state history)
    (source.countBound stage state history)
    (source.sourceLaw stage state history)

theorem state_dependent_failure_of_counted_source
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
    (source : CountedSourceLaw P live observed frames trace)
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
  exact state_dependent_failure_of_prefix_source P observed observable
    live liveMeasurable
    frames trace measurableChildren
    (counted_source_good_total P observed observable live liveMeasurable
      frames trace
      measurableChildren source)
    draws drawLaw wrongOrMissing coverage

end Cryptopals.Fault66StateDependentSourceResult
