import Fault66FirstMissingActual
import Fault66GlobalPriorFrames
import Fault66DirectConsumedPath

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! An empty on-demand stage scan consumes the whole indexed candidate
tape and follows a valid complete continuation path in the run's frames. -/
namespace Cryptopals.Fault66ActualEmptyValidPath

open Cryptopals.FaultOracle
open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66DirectConsumedPath
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66IndexedTapeLength
open Cryptopals.Fault66FirstSuccessHost
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66ActualGoodPairChild
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66SourceTrialBridge

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem consumed_eq_full_of_equal_length {Ω : Type*} {G : Type}
    (points : Ω → Nat → List G)
    (target : Ω → Nat → G → Option Bool)
    (observe : Ω → Nat → G → Bool)
    (run : Ω) (stage : Nat)
    (sameLength : (consumedPoints points target observe run stage).length =
      (points run stage).length) :
    consumedPoints points target observe run stage =
      points run stage := by
  have reconstructed := consumed_reconstructs points target observe
    run stage
  have lengths := congrArg List.length reconstructed
  simp only [List.length_append] at lengths
  have unreadEmpty :
      (firstSuccessSplit (target run stage) (observe run stage)
        (points run stage)).2 = [] := by
    apply List.length_eq_zero_iff.mp
    omega
  simpa only [unreadEmpty, List.append_nil] using reconstructed

theorem actual_empty_scan_valid_path
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (raw : RawSource) (world : World) (stage : Fin 123)
    (empty : scan (actualTarget world full stage.val)
      (actualObserve world full stage.val)
      (actualLazyPoints templates full raw world stage.val) = none) :
    ValidPath (choices ((actualFrames templates full raw world) stage))
      (keep ((actualFrames templates full raw world) stage))
      attempts [] (actualTrace templates full raw world stage) := by
  let draws : Fin requests → Unit → RawTable := fun slot _ => raw slot
  let worlds : Unit → World := fun _ => world
  let frames := actualFrames templates full raw world
  have lengths := indexed_lazy_completed_or_exhausted
    frames draws worlds full () stage
  have usedLength :
      (actualLazyPoints templates full raw world stage.val).length =
        attempts := by
    rcases lengths with hit | exhausted
    · change (scan (actualTarget world full stage.val)
        (actualObserve world full stage.val)
        (actualLazyPoints templates full raw world stage.val)).isSome =
          true at hit
      rw [empty] at hit
      cases hit
    · exact exhausted
  have eagerLength :
      (indexedPoints frames draws worlds () stage.val).length =
        attempts := indexed_points_length frames draws worlds () stage
  have pointsEq :
      actualLazyPoints templates full raw world stage.val =
        pathPoints (indexedPointOf draws () stage) []
          (actualTrace templates full raw world stage) := by
    calc
      actualLazyPoints templates full raw world stage.val =
          indexedPoints frames draws worlds () stage.val :=
        consumed_eq_full_of_equal_length
          (indexedPoints frames draws worlds)
          (stageTarget (fun sample => faultOf (worlds sample))
            (fun index => full.take index))
          (stageObserve (fun sample => faultOf (worlds sample)) full)
          () stage.val (usedLength.trans eagerLength.symm)
      _ = pathPoints (indexedPointOf draws () stage) []
            (actualTrace templates full raw world stage) :=
        indexed_points_at_stage frames draws worlds () stage
  have knownEq : ∀ history,
      (frames stage history).known = full.take stage.val := by
    intro history
    change (globalFrames templates (sourceKeys raw)
      (completedHistory templates draws worlds full ())
      (completed_history_bound templates draws worlds full ())
      stage history).known = full.take stage.val
    rw [global_frames_known_eq]
    exact templateKnown stage history
  have fullEq : ∀ history,
      fullBits (frames stage history) = full := by
    intro history
    change fullBits (globalFrames templates (sourceKeys raw)
      (completedHistory templates draws worlds full ())
      (completed_history_bound templates draws worlds full ())
      stage history) = full
    rw [global_frames_full_bits_eq]
    exact templateFull stage history
  exact empty_scan_is_direct_valid_path (frames stage)
    (indexedPointOf draws () stage)
    (actualLazyPoints templates full raw world stage.val)
    (faultOf world) (full.take stage.val) full
    (actualTrace templates full raw world stage)
    knownEq fullEq
    (indexed_trace_realized frames draws worlds () stage)
    pointsEq (by
      have targetEq : actualTarget world full stage.val =
          (fun point => classify (faultOf world) point
            (full.take stage.val)) := by
        funext point
        simp [actualTarget, stageTarget, stage.isLt]
      have observeEq : actualObserve world full stage.val =
          (fun point => oracle (faultOf world) point point full) := by
        funext point
        simp [actualObserve, stageObserve, stage.isLt]
      simpa only [targetEq, observeEq] using empty)

end Cryptopals.Fault66ActualEmptyValidPath
