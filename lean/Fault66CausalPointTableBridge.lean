import Fault66IndexedPointTape
import Fault66ActualNativeVisitFreshness

set_option autoImplicit false
set_option Elab.async false

/-! Map the chronological source-dependent point stream back to raw-table
    positions once every stage tape is known to be the reserved-slot prefix. -/
namespace Cryptopals.Fault66CausalPointTableBridge

open Cryptopals.Fault66CausalScanBridge
open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.Fault66NativeVisitSchedule
open Cryptopals.Fault66CausalActualVisitBridge
open Cryptopals.Fault66ActualNativeStreamCoupling
open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66ActualGoodPairChild
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66FirstSuccessHost
open Cryptopals.Fault66FirstSuccessSplit
open Cryptopals.Fault66IndexedPointTape
open Cryptopals.Fault66IndexedNativeStreamCoupling
open Cryptopals.Fault66CausalTableController
open Cryptopals.FiniteAdaptiveStreamReplay
open Cryptopals.Fault66CausalPointController
open Cryptopals.Fault66ActualNativeVisitFreshness
open Cryptopals.FiniteVisitAssignment

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable

theorem native_point_stream_eq_visit_map {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (sourcePoint : Nat → G)
    (stageMap : ∀ stage, stage < 123 →
      points stage = (stageVisits stage (points stage).length).map sourcePoint)
    (remaining stage : Nat) (within : stage + remaining ≤ 123) :
    nativePointStream points target observe remaining stage =
      (nativeVisits points target observe remaining stage).map sourcePoint := by
  induction remaining generalizing stage with
  | zero => rfl
  | succ previous ih =>
      let tape := points stage
      let head := scanWithCounts (target stage) (observe stage) tape
      have stageBound : stage < 123 := by omega
      have countLe : head.2.1 ≤ tape.length :=
        (scan_with_counts_bounds (target stage) (observe stage) tape).2
      have currentEq : tape.take head.2.1 =
          (stageVisits stage head.2.1).map sourcePoint := by
        calc
          tape.take head.2.1 =
              ((stageVisits stage tape.length).map sourcePoint).take head.2.1 :=
            congrArg (fun xs => xs.take head.2.1) (stageMap stage stageBound)
          _ = _ := by
            simp only [stageVisits]
            rw [← List.map_take, ← List.map_take, List.take_range,
              Nat.min_eq_left countLe]
      cases found : head.1 with
      | none =>
          simpa [nativePointStream, nativeVisits, tape, head,
            found] using currentEq
      | some bit =>
          have nextBound : stage + 1 + previous ≤ 123 := by omega
          have tailEq := ih (stage + 1) nextBound
          simp [nativePointStream, nativeVisits, tape, head,
            found, currentEq, tailEq]

theorem actual_lazy_stage_is_slot_map
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (stage : Fin 123) :
    actualLazyPoints templates full raw world stage.val =
      (stageVisits stage.val
        (actualLazyPoints templates full raw world stage.val).length).map
        (fun index => sampledPoint
          (visitTable (fun slot (_ : Unit) => raw slot) () index)) := by
  let eager := indexedPoints (actualFrames templates full raw world)
    (fun slot (_ : Unit) => raw slot) (fun _ => world) () stage.val
  let used := actualLazyPoints templates full raw world stage.val
  have reconstructed : used ++
      (firstSuccessSplit (actualTarget world full stage.val)
        (actualObserve world full stage.val) eager).2 = eager := by
    exact consumed_reconstructs
      (indexedPoints (actualFrames templates full raw world)
        (fun slot (_ : Unit) => raw slot) (fun _ => world))
      (Cryptopals.Fault66ConcreteObservationLaw.stageTarget
        (fun (_ : Unit) => Cryptopals.Fault66DirectConstructedTrace.faultOf world)
        (fun index => full.take index))
      (Cryptopals.Fault66ConcreteObservationLaw.stageObserve
        (fun (_ : Unit) => Cryptopals.Fault66DirectConstructedTrace.faultOf world)
        full) () stage.val
  have prefixEq : used = eager.take used.length := by
    rw [← reconstructed]
    exact List.take_append_length.symm
  have cap : used.length ≤ attempts := by
    exact indexed_lazy_stage_bound
      (actualFrames templates full raw world)
      (fun slot (_ : Unit) => raw slot) (fun _ => world)
      full () stage
  calc
    used = eager.take used.length := prefixEq
    _ = ((List.range attempts).map
          (fun trial => sampledPoint
            (visitTable (fun slot (_ : Unit) => raw slot) ()
              (stage.val * attempts + trial)))).take used.length := by
        exact congrArg (fun xs => xs.take used.length)
          (indexed_points_eq_sampled_table_map
            (actualFrames templates full raw world)
            (fun slot (_ : Unit) => raw slot) (fun _ => world)
            () stage)
    _ = (stageVisits stage.val used.length).map
          (fun index => sampledPoint
            (visitTable (fun slot (_ : Unit) => raw slot) () index)) := by
        simp only [stageVisits, ← List.map_take, List.take_range,
          Nat.min_eq_left cap, List.map_map, Function.comp_def]

theorem actual_point_stream_eq_visited_table_points
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World) :
    nativePointStream (actualLazyPoints templates full raw world)
        (actualTarget world full) (actualObserve world full) 123 0 =
      (actualVisitedTables templates full raw world).map sampledPoint := by
  have stageMap (stage : Nat) (inRange : stage < 123) :=
    actual_lazy_stage_is_slot_map templates full raw world ⟨stage, inRange⟩
  have mapped := native_point_stream_eq_visit_map
    (actualLazyPoints templates full raw world)
    (actualTarget world full) (actualObserve world full)
    (fun index => sampledPoint
      (visitTable (fun slot (_ : Unit) => raw slot) () index))
    stageMap 123 0 (by omega)
  simpa only [actualNativeVisits, actualVisitedTables, List.map_map,
    Function.comp_def] using mapped

theorem visits_from_tables_eq_points
    (world : World) (full : List Bool)
    (history values : List RawTable) :
    visitsFromValues (nextTableSlot world full) history values =
      visitsFromValues
        (nextSlot (actualTarget world full) (actualObserve world full))
        (history.map sampledPoint) (values.map sampledPoint) := by
  induction values generalizing history with
  | nil => rfl
  | cons table rest ih =>
      simp only [visitsFromValues, List.map_cons, nextTableSlot]
      cases chosen : nextSlot (actualTarget world full)
          (actualObserve world full) (history.map sampledPoint) with
      | none => rfl
      | some slot =>
          simpa only [List.map_append, List.map_cons, List.map_nil] using
            congrArg (slot :: ·) (ih (history ++ [table]))

theorem actual_causal_table_visits_eq_native
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World) :
    visitsFromValues (nextTableSlot world full) []
        (actualVisitedTables templates full raw world) =
      actualNativeVisits templates full raw world := by
  rw [visits_from_tables_eq_points]
  simp only [List.map_nil]
  rw [← actual_point_stream_eq_visited_table_points]
  exact actual_causal_point_visits_eq_native templates full raw world

theorem actual_visited_tables_admit_causal_indexed_replay
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (raw : RawSource) (world : World)
    (fallback : Nat → RawTable) :
    ∃ assigned : Fin requests → RawTable,
      visitsFromOracle (nextTableSlot world full)
          (atFin assigned fallback) []
          (actualVisitedTables templates full raw world).length =
        actualNativeVisits templates full raw world ∧
      (actualNativeVisits templates full raw world).map
          (atFin assigned fallback) =
        actualVisitedTables templates full raw world ∧
      ∀ slot : Fin requests,
        slot.val ∉ actualNativeVisits templates full raw world →
          assigned slot = fallback slot.val := by
  have replay := actual_schedule_admits_causal_replay
    templates full raw world (nextTableSlot world full) fallback
    (actualVisitedTables templates full raw world)
    (actual_causal_table_visits_eq_native templates full raw world)
  obtain ⟨assigned, visitsEq, outputs, untouched⟩ := replay
  have lengthEq : (actualVisitedTables templates full raw world).length =
      (actualNativeVisits templates full raw world).length := by
    simp [actualVisitedTables]
  have outputsExact :
      (actualNativeVisits templates full raw world).map
          (atFin assigned fallback) =
        actualVisitedTables templates full raw world := by
    rw [← lengthEq, List.take_length] at outputs
    exact outputs
  exact ⟨assigned, visitsEq, outputsExact, untouched⟩

end Cryptopals.Fault66CausalPointTableBridge
