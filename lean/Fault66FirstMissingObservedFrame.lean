import Fault66FirstMissingActual
import Fault66ObservedStateFrame

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Every prefix of an actually reached complete first-failure trace is
reached, so its observed-state frame is the source's actual frame. -/
namespace Cryptopals.Fault66FirstMissingObservedFrame

open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66ObservedStateFrame
open Cryptopals.Fault66ActualObservedPriorTranscript
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualGoodPairChild
open Cryptopals.Fault66NativeReachedPrefix
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem first_empty_trace_prefix_reached
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (stage : Fin 123) (history tail : List Nat)
    (firstReached : actualReachedEvent templates full stage
      (actualTrace templates full raw world stage) raw world)
    (segmentEq : actualTrace templates full raw world stage =
      history ++ tail) :
    actualReachedEvent templates full stage history raw world := by
  let draws : Fin requests → Unit → RawTable :=
    fun slot _ => raw slot
  let worlds : Unit → World := fun _ => world
  let frames := actualFrames templates full raw world
  change indexedReachedHistory frames draws worlds full () stage
    (actualTrace templates full raw world stage).length
      (actualTrace templates full raw world stage) at firstReached
  change indexedReachedHistory frames draws worlds full () stage
    history.length history
  have shorter : history.length ≤
      (actualTrace templates full raw world stage).length := by
    rw [segmentEq]
    simp
  constructor
  · exact ⟨firstReached.1.1, le_trans shorter firstReached.1.2⟩
  · change (actualTrace templates full raw world stage).take
      history.length = history
    rw [segmentEq]
    simp

theorem observed_frame_eq_actual_at_first_empty_prefix
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (stage : Fin 123) (history tail : List Nat)
    (within : history.length < attempts)
    (firstReached : actualReachedEvent templates full stage
      (actualTrace templates full raw world stage) raw world)
    (segmentEq : actualTrace templates full raw world stage =
      history ++ tail) :
    observedFrame templates full stage
      (actualObservedPrior templates full stage raw world) history =
      (actualFrames templates full raw world) stage history := by
  exact observed_frame_eq_actual_on_reached templates full stage
    (actualObservedPrior templates full stage raw world) history
    within (raw, world)
    (first_empty_trace_prefix_reached templates full raw world stage
      history tail firstReached segmentEq) rfl

end Cryptopals.Fault66FirstMissingObservedFrame
