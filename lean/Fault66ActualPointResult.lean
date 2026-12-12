import Fault66ActualNativeResult
import Fault66CausalPointTableBridge
import Fault66PointStreamResult
import Fault66PointStreamTerminal

set_option autoImplicit false
set_option Elab.async false

/-! The complete native modeled result and both work counters are determined
    by the actual visited point transcript. This covers successful and
    incomplete 123-stage schedules, including the final public-point bit. -/
namespace Cryptopals.Fault66ActualPointResult

open Cryptopals.Fault66ActualNativeResult
open Cryptopals.Fault66ActualNativeStreamCoupling
open Cryptopals.Fault66CausalPointTableBridge
open Cryptopals.Fault66PointStreamResult
open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66NativeLoopSchedule
open Cryptopals.Fault66PointStreamTerminal
open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.Fault66IndexedLazyPoints

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Source := (Fin requests → RawTable) × World

theorem actual_native_scalar_result_from_visited_points
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (base publicPoint : Point)
    (source : Source) :
    actualNativeScalarResult templates full base publicPoint source =
      streamScalarResult (actualTarget source.2 full)
        (actualObserve source.2 full) base publicPoint
        ((actualVisitedTables templates full source.1 source.2).map
          Cryptopals.Fault66CausalTableController.sampledPoint) := by
  unfold actualNativeScalarResult
  rw [native_scalar_result_from_point_stream]
  rw [actual_point_stream_eq_visited_table_points]

theorem actual_visited_controller_terminal
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (source : Source) :
    Cryptopals.Fault66CausalTableController.nextTableSlot
      source.2 full
      (actualVisitedTables templates full source.1 source.2) = none := by
  let points := actualLazyPoints templates full source.1 source.2
  let target := actualTarget source.2 full
  let observe := actualObserve source.2 full
  have pointCap (stage : Nat) (within : stage < 123) :
      (points stage).length ≤
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage := by
    simpa only [points, actualLazyPoints] using
      indexed_lazy_stage_bound
        (Cryptopals.Fault66ActualGoodPairChild.actualFrames
          templates full source.1 source.2)
        (fun slot (_ : Unit) => source.1 slot) (fun _ => source.2)
        full () ⟨stage, within⟩
  have emptyLength (stage : Nat) (within : stage < 123)
      (empty :
        (scanWithCounts (target stage) (observe stage)
          (points stage)).1 = none) :
      (points stage).length =
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage := by
    have completed := indexed_lazy_completed_or_exhausted
      (Cryptopals.Fault66ActualGoodPairChild.actualFrames
        templates full source.1 source.2)
      (fun slot (_ : Unit) => source.1 slot) (fun _ => source.2)
      full () ⟨stage, within⟩
    change (Cryptopals.FaultOracle.scan (target stage)
        (observe stage) (points stage)).isSome ∨
      (points stage).length =
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage at completed
    have scanNone :
        Cryptopals.FaultOracle.scan (target stage)
          (observe stage) (points stage) = none := by
      rw [← scan_with_counts_result]
      exact empty
    rcases completed with hit | exhausted
    · simp [scanNone] at hit
    · exact exhausted
  have terminal := initial_native_point_stream_terminal
    points target observe pointCap emptyLength
  rw [actual_point_stream_eq_visited_table_points] at terminal
  exact terminal

end Cryptopals.Fault66ActualPointResult
