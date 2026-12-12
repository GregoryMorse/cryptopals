import Fault66RawNativeVisitWitness
import Fault66RawCompletedCandidates

set_option autoImplicit false
set_option Elab.async false

/-! A completed sequential raw-word run and the source-shaped native
    123-stage loop have the same scalar, candidate count and query count.
    Literal Python/C# program semantics and physical source laws are outside
    this theorem. -/
namespace Cryptopals.Fault66RawNativeWholeJoin

open Cryptopals.Fault66CausalRawRun
open Cryptopals.Fault66CausalTableController (sampledPoint)
open Cryptopals.Fault66RawCompletedCandidates
open Cryptopals.Fault66RawNativeVisitWitness
open Cryptopals.Fault66ActualNativeStreamCoupling
open Cryptopals.Fault66ActualNativeResult
open Cryptopals.Fault66PointStreamResult
open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66CausalOrderedFill (rawSummary)

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem controller_raw_run_has_native_result_witness
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (world : World) (full : List Bool) (stream : List Raw)
    (base publicPoint : Point)
    (stopped : (run world full requests [] stream).reason =
      StopReason.controller) :
    ∃ assigned : Fin requests → RawTable,
      actualVisitedTables templates full assigned world =
        (run world full requests [] stream).tables ∧
      actualNativeScalarResult templates full base publicPoint
        (assigned, world) =
        streamScalarResult (actualTarget world full)
          (actualObserve world full) base publicPoint
          (completedPoints (run world full requests [] stream)) := by
  obtain ⟨assigned, visitEq, nativeEq⟩ :=
    controller_raw_run_has_native_visit_result_witness
      templates world full stream base publicPoint stopped
  have clean : (run world full requests [] stream).reason ≠
      StopReason.sampler := by simp [stopped]
  have completedEq : completedPoints (run world full requests [] stream) =
      (run world full requests [] stream).tables.map sampledPoint := by
    simpa only [rawSummary] using
      completed_points_eq_raw_points_of_no_sampler
        world full requests [] stream clean
  refine ⟨assigned, visitEq, ?_⟩
  exact nativeEq.trans (congrArg
    (streamScalarResult (actualTarget world full)
      (actualObserve world full) base publicPoint) completedEq.symm)

end Cryptopals.Fault66RawNativeWholeJoin
