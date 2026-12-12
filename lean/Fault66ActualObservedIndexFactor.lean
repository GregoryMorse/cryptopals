import Fault66ActualObservedPriorTranscript
import FiniteFiberObservationFactor

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! At a strict current prefix, the actual observed earlier-stage
transcript factors through the actual finite raw/output prior index. -/
namespace Cryptopals.Fault66ActualObservedIndexFactor

open Cryptopals.FiniteFiberObservationFactor
open Cryptopals.Fault66ActualObservedPriorTranscript
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev Source := RawSource × World
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev PriorState (stage : Fin 123) (count : Nat) :=
  (PriorSlot stage count → RawTable) ×
    ((Point × Point) → Option Sample)

noncomputable def actualObservedOnIndex
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) :
    PriorState stage history.length → PriorTraceState stage :=
  factor
    (fun source : Source => actualPriorIndex templates full stage history
      source.1 source.2)
    (fun source : Source => actualObservedPrior templates full stage
      source.1 source.2)

theorem actual_observed_factors_through_prior_index
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (raw : RawSource) (world : World) :
    actualObservedOnIndex templates full stage history
        (actualPriorIndex templates full stage history raw world) =
      actualObservedPrior templates full stage raw world := by
  unfold actualObservedOnIndex
  exact factor_at
    (fun source : Source => actualPriorIndex templates full stage history
      source.1 source.2)
    (fun source : Source => actualObservedPrior templates full stage
      source.1 source.2)
    (by
      intro first second same
      exact actual_prior_index_fixes_observed_prior templates full
        templateKnown templateFull stage history within
        first.1 second.1 first.2 second.2 same)
    (raw, world)

end Cryptopals.Fault66ActualObservedIndexFactor
