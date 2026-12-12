import Fault66RawControllerTerminal
import Fault66IndexedSummaryJoin

set_option autoImplicit false
set_option Elab.async false

/-! A completed sequential raw-word run has an indexed witness whose
    source-shaped native 123-stage loop returns the same scalar and counters.
    This joins the two Lean programs; mapping either language implementation
    to the source-shaped program remains a separate source audit. -/
namespace Cryptopals.Fault66RawNativeVisitWitness

open Cryptopals.Fault66CausalRawRun
open Cryptopals.Fault66CausalTableController
open Cryptopals.Fault66NativeRawStreamWindow
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedStreamWindows
open Cryptopals.Fault66CausalTranscriptMass
open Cryptopals.Fault66CausalOrderedFill (rawSummary)
open Cryptopals.Fault66IndexedSummaryJoin
open Cryptopals.Fault66ActualNativeStreamCoupling
open Cryptopals.Fault66ActualNativeResult
open Cryptopals.Fault66ActualPointResult
open Cryptopals.Fault66PointStreamResult
open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66RawControllerTerminal
open Cryptopals.FiniteAdaptiveTranscriptEvent
open Cryptopals.FiniteSequentialAdaptiveLaw

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem controller_raw_run_has_native_visit_result_witness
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
          ((run world full requests [] stream).tables.map sampledPoint) := by
  let report := run world full requests [] stream
  let fallback : Nat → RawTable := fun _ _ => 0
  obtain ⟨assigned, mapped⟩ := raw_run_transcript_has_indexed_assignment
    world full fallback requests stream
  have slotsFull := finite_requested_slots_full_for_run
    world full requests stream
  have prefixObserved :
      observedFromOracle (finiteNext world full) assigned []
        report.tables.length = report.tables :=
    (observed_exact_iff_fixed_slots (finiteNext world full)
      assigned [] report.tables slotsFull).mpr mapped
  have terminal : TerminalCondition (finiteNext world full)
      [] report.tables requests := by
    right
    have nextNone := controller_stop_next_none
      world full requests [] stream stopped
    simpa [report, finiteNext] using nextNone
  have within : report.tables.length ≤ requests := by
    have distinct := finite_requested_slots_nodup
      world full [] report.tables
    have count := List.Nodup.length_le_card distinct
    simpa only [report, slotsFull, Fintype.card_fin] using count
  have observed :
      observedFromOracle (finiteNext world full) assigned []
        requests = report.tables :=
    (observed_oracle_terminal_iff_prefix (finiteNext world full)
      assigned [] report.tables requests within slotsFull).mpr
        ⟨prefixObserved, terminal⟩
  have nativeObserved := indexed_native_observed_transcript
    templates full (assigned, world)
  have visitEq : actualVisitedTables templates full assigned world =
      report.tables := by
    exact nativeObserved.symm.trans observed
  refine ⟨assigned, visitEq, ?_⟩
  have nativeResult := actual_native_scalar_result_from_visited_points
    templates full base publicPoint (assigned, world)
  simpa only [visitEq] using nativeResult

end Cryptopals.Fault66RawNativeVisitWitness
