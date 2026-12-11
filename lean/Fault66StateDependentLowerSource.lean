import Fault66StateDependentSourceResult

set_option autoImplicit false
set_option Elab.async false

/-! The adaptive source may be a mixture of prior-table/output fibers with
different query sets. Its useful invariant is a lower bound on good-child
mass in each reached state, not necessarily one fixed exact count ratio.
This contract feeds the already checked 123-stage failure theorem. -/
namespace Cryptopals.Fault66StateDependentLowerSource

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

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (1 * (2 * 2 ^ 124))

structure LowerSourceLaw
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (live : Set Ω)
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (trace : Ω → Fin 123 → List Nat) where
  good : ∀ stage, PriorTraceState stage → List Nat → Set Ω
  goodToChild : ∀ stage state history,
    history.length < attempts →
    good stage state history ⊆
      (live ∩ stateEvent stage (observed stage) state) ∩
        goodPrefix (fun run => trace run stage) history
          (fun choice : Fin (choices (frames stage state) history) =>
            keep (frames stage state) history choice.val)
  lowerMass : ∀ stage state history,
    P.real (statePrefix
      (live ∩ stateEvent stage (observed stage) state)
      (fun run => trace run stage) history) / 4097 ≤
        P.real (good stage state history)

theorem lower_source_good_total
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
    (source : LowerSourceLaw P live observed frames trace) :
    ∀ stage state history, history.length < attempts →
      P.real (statePrefix
        (live ∩ stateEvent stage (observed stage) state)
        (fun run => trace run stage) history) / 4097 ≤
        ∑ choice : Fin (choices (frames stage state) history),
          if keep (frames stage state) history choice.val then 0 else
            P.real (statePrefix
              (live ∩ stateEvent stage (observed stage) state)
              (fun run => trace run stage)
              (history ++ [choice.val])) := by
  intro stage state history short
  let stateSet := live ∩ stateEvent stage (observed stage) state
  have stateMeasurable : MeasurableSet stateSet :=
    liveMeasurable.inter
      (observable stage (measurableSet_singleton _))
  calc
    P.real (statePrefix stateSet (fun run => trace run stage) history) /
        4097 ≤ P.real (source.good stage state history) :=
      source.lowerMass stage state history
    _ ≤ P.real (stateSet ∩ goodPrefix
        (fun run => trace run stage) history
        (fun choice : Fin (choices (frames stage state) history) =>
          keep (frames stage state) history choice.val)) :=
      measureReal_mono (source.goodToChild stage state history short)
    _ = ∑ choice : Fin (choices (frames stage state) history),
          if keep (frames stage state) history choice.val then 0 else
            P.real (statePrefix stateSet (fun run => trace run stage)
              (history ++ [choice.val])) :=
      state_good_prefix_mass P stateSet stateMeasurable
        (fun run => trace run stage) history
        (fun choice : Fin (choices (frames stage state) history) =>
          keep (frames stage state) history choice.val)
        (measurableChildren stage state history)

theorem state_dependent_failure_of_lower_source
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
    (source : LowerSourceLaw P live observed frames trace)
    (draws : Fin requests → Ω → RawTable)
    (drawLaw : ∀ index, HasLaw (draws index)
      (uniformOn (Set.univ : Set RawTable)) P)
    (wrongOrMissing : Set Ω)
    (coverage : wrongOrMissing ⊆
      (⋃ stage : Fin 123,
        ⋃ state : PriorTraceState stage,
          stageFailure (frames stage state)
            (statePrefix
              (live ∩ stateEvent stage (observed stage) state)
              (fun run => trace run stage))) ∪
        samplerExhaustion draws) :
    P.real wrongOrMissing ≤ (1 : ℝ) / 2 ^ 128 := by
  exact state_dependent_failure_of_prefix_source P observed observable
    live liveMeasurable frames trace measurableChildren
    (lower_source_good_total P observed observable live liveMeasurable
      frames trace measurableChildren source)
    draws drawLaw wrongOrMissing coverage

end Cryptopals.Fault66StateDependentLowerSource
