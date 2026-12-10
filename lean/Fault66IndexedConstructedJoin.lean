import Fault66IndexedRawTrace
import Fault66ConstructedGoodChild
import Fault66FinitePriorTranscript

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Realize the constructed adaptive trace from the same bounded,
stage-and-candidate-indexed raw tables used by the direct sampled trace. -/
namespace Cryptopals.Fault66IndexedConstructedJoin

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectConsumedPath
open Cryptopals.Fault66ConstructedGoodChild
open Cryptopals.Fault66IndexedRawTrace

private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem constructed_slot_trace_eq_sampled {Ω : Type*}
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Fin 123) :
    constructedTrace observed frames
      (fun stage _state history sample =>
        slotTable draws stage history sample)
      worlds run stage =
    hostTrace (frames stage (observed stage run))
      (sampledKeys draws run stage) (worlds run) attempts [] := by
  change hostTrace (frames stage (observed stage run))
    (fun past => sampledKey (slotTable draws stage past run))
    (worlds run) attempts [] = _
  exact full_slot_trace_eq_sampled
    (frames stage (observed stage run)) draws run stage (worlds run)

theorem constructed_slot_trace_realized {Ω : Type*}
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) (stage : Fin 123) :
    RecordedRealization (frames stage (observed stage run))
      (hostPoint (sampledKeys draws run stage)) (faultOf (worlds run))
      attempts []
      (constructedTrace observed frames
        (fun stage _state history sample =>
          slotTable draws stage history sample)
        worlds run stage) := by
  rw [constructed_slot_trace_eq_sampled observed frames draws worlds run stage]
  exact sampled_trace_realized
    (fun _stage => frames stage (observed stage run))
    draws run stage (worlds run) attempts []

end Cryptopals.Fault66IndexedConstructedJoin
