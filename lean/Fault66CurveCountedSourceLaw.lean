import Fault66StateDependentSourceResult
import Fault66CurvePriorStateMixture

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Instantiate the adaptive source certificate with the curve's actual
accepted-table and fresh-good-function counts. One output function is shared
across stages; the distribution of its fixed-SHA host implementation remains
an explicit source-law premise. -/
namespace Cryptopals.Fault66CurveCountedSourceLaw

open MeasureTheory ProbabilityTheory
open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66CurveFreshFunctionLaw
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66FullWorldFiberLift
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66FinitePriorPartition
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66MeasuredPrefixBridge
open Cryptopals.Fault66StateRestrictedPrefix
open Cryptopals.Fault66StateDependentSourceResult
open Cryptopals.Fault66DirectChoiceTree

private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

noncomputable local instance : Fintype Point := Fintype.ofFinite _

attribute [local irreducible]
  Cryptopals.Fault66FullWorldFiberLift.eventWorlds
  Cryptopals.Fault66CurvePriorStateMixture.liftedFreshGood
  Cryptopals.Fault66AcceptedTableMixture.successfulTables

noncomputable def curveCountedEvent
    {Ω : Type*}
    (live : Set Ω)
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (trace : Ω → Fin 123 → List Nat)
    (tables : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → Ω → RawTable)
    (worlds : Ω → World)
    (Event : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → World → Prop)
    (stage : Fin 123) (state : PriorTraceState stage)
    (history : List Nat) : Set Ω :=
  statePrefix (live ∩ stateEvent stage (observed stage) state)
    (fun run => trace run stage) history ∩
    {run | (tables stage state history run, worlds run) ∈
      liftedFreshGood (frames stage state history)
        (Event stage state history)}

noncomputable def curveCountedSourceLaw
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (live : Set Ω)
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (trace : Ω → Fin 123 → List Nat)
    (tables : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → Ω → RawTable)
    (worlds : Ω → World)
    (Event : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → World → Prop)
    (determined : ∀ stage state history,
      ∀ first second : World,
        (∀ input ∈ (frames stage state history).prior,
          first input = second input) →
        (Event stage state history first ↔
          Event stage state history second))
    (eventNonempty : ∀ stage state history,
      Nonempty (EventFunctions (Event stage state history)))
    (goodToChild : ∀ stage state history,
      history.length <
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage →
      curveCountedEvent live observed frames trace tables worlds Event
        stage state history ⊆
        (live ∩ stateEvent stage (observed stage) state) ∩
          goodPrefix (fun run => trace run stage) history
            (fun choice : Fin (choices (frames stage state) history) =>
              keep (frames stage state) history choice.val))
    (sourceLaw : ∀ stage state history,
      P.real (curveCountedEvent live observed frames trace tables worlds
        Event stage state history) =
        P.real (statePrefix
          (live ∩ stateEvent stage (observed stage) state)
          (fun run => trace run stage) history) *
          (((liftedFreshGood (frames stage state history)
            (Event stage state history)).card : ℝ) /
            (successfulTables.card *
              (eventWorlds (Event stage state history)).card : Nat))) :
    CountedSourceLaw P live observed frames trace := by
  classical
  refine {
    countedGood := curveCountedEvent live observed frames trace
      tables worlds Event
    total := fun stage state history =>
      successfulTables.card *
        (eventWorlds (Event stage state history)).card
    goodCount := fun stage state history =>
      (liftedFreshGood (frames stage state history)
        (Event stage state history)).card
    totalPositive := ?_
    countBound := ?_
    goodToChild := goodToChild
    sourceLaw := sourceLaw }
  · intro stage state history
    have worldPositive :
        0 < (eventWorlds (Event stage state history)).card := by
      rw [event_worlds_card]
      exact Fintype.card_pos_iff.mpr (eventNonempty stage state history)
    exact Nat.mul_pos successful_tables_positive worldPositive
  · intro stage state history
    exact local_curve_fiber_bound (frames stage state history)
      (Event stage state history)
      (determined stage state history)
      (eventNonempty stage state history)

end Cryptopals.Fault66CurveCountedSourceLaw
