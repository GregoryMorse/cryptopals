import Fault66GlobalFrameTraceInvariance
import Fault66IndexedLazyPoints

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Define each earlier stage's completed history from the constructed
indexed trace, stopping after the candidate points actually consumed by the
first-success scan. The history is bounded by the stage attempt budget.
Installing these histories in global-prior frames leaves the same traces,
points, consumed prefixes and completed histories. This establishes a
noncircular deterministic model of the completed histories. The finer
revealed-output event and its conditional law remain separate obligations. -/
namespace Cryptopals.Fault66ActualCompletedHistory

open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66IndexedTapeLength
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66GlobalFrameTraceInvariance
open Cryptopals.Fault66FirstSuccessHost

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

noncomputable def completedHistory {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) : Fin 123 → List Nat :=
  fun stage =>
    (indexedTrace frames draws worlds run stage).take
      ((indexedLazyPoints frames draws worlds fullBits run stage.val).length)

theorem completed_history_bound {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) (stage : Fin 123) :
    (completedHistory frames draws worlds fullBits run stage).length ≤
      attempts := by
  have traceLength :
      (indexedTrace frames draws worlds run stage).length = attempts :=
    host_trace_length (frames stage) (sampledKeys draws run stage)
      (worlds run) attempts []
  simpa only [completedHistory, List.length_take, traceLength] using
    (Nat.min_le_right
      (indexedLazyPoints frames draws worlds fullBits run stage.val).length
      attempts)

theorem indexed_points_global_frames_eq {Ω : Type*}
    (templates : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (run : Ω)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) :
    indexedPoints
      (globalFrames templates (sampledKeys draws run)
        completed completedBound)
      draws worlds run stage.val =
    indexedPoints templates draws worlds run stage.val := by
  rw [indexed_points_at_stage, indexed_points_at_stage]
  rw [indexed_trace_global_frames_eq]

theorem indexed_lazy_points_global_frames_eq {Ω : Type*}
    (templates : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts)
    (stage : Fin 123) :
    indexedLazyPoints
      (globalFrames templates (sampledKeys draws run)
        completed completedBound)
      draws worlds fullBits run stage.val =
    indexedLazyPoints templates draws worlds fullBits run stage.val := by
  unfold indexedLazyPoints consumedPoints
  rw [indexed_points_global_frames_eq templates draws worlds run
    completed completedBound stage]

theorem completed_history_global_frames_eq {Ω : Type*}
    (templates : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω)
    (completed : Fin 123 → List Nat)
    (completedBound : ∀ previous,
      (completed previous).length ≤ attempts) :
    completedHistory
      (globalFrames templates (sampledKeys draws run)
        completed completedBound)
      draws worlds fullBits run =
    completedHistory templates draws worlds fullBits run := by
  funext stage
  unfold completedHistory
  rw [indexed_trace_global_frames_eq]
  rw [indexed_lazy_points_global_frames_eq templates draws worlds
    fullBits run completed completedBound stage]

theorem actual_completed_history_self_consistent {Ω : Type*}
    (templates : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (fullBits : List Bool)
    (run : Ω) :
    let completed := completedHistory templates draws worlds fullBits run
    let completedBound : ∀ previous,
      (completed previous).length ≤ attempts :=
      completed_history_bound templates draws worlds fullBits run
    completedHistory
      (globalFrames templates (sampledKeys draws run)
        completed completedBound)
      draws worlds fullBits run = completed := by
  exact completed_history_global_frames_eq templates draws worlds
    fullBits run _ _

end Cryptopals.Fault66ActualCompletedHistory
