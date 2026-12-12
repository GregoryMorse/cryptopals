import Fault66CausalRawBoundUniform
import Fault66PointStreamResult

set_option autoImplicit false
set_option Elab.async false

/-! A reached exhausted raw table is recorded for source accounting, but
    no candidate point is constructed from it. The completed-candidate view
    removes precisely that trailing table and retains the same result law. -/
namespace Cryptopals.Fault66RawCompletedCandidates

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle (coefficient expectedBits)
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66PostLeadingBits
open Cryptopals.Fault66CausalRawRun
open Cryptopals.Fault66CausalResultLaw
open Cryptopals.Fault66CausalOrderedFill
open Cryptopals.Fault66CausalRawBoundUniform
open Cryptopals.Fault66PointStreamResult
open Cryptopals.Fault66CausalTableController
open Cryptopals.Fault66CurveInputInjective (scalarPoint)
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66NativeRawStreamWindow
open Cryptopals.FirstAcceptedStreamCoupling
open Cryptopals.FirstAcceptedStreamWindows

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTape :=
  Cryptopals.FirstAcceptedSpliceSequence.Tape Raw (256 * requests)
private abbrev RawSource := RawTape × World
private abbrev IndexedSource := (Fin requests → RawTable) × World

theorem run_tables_eq_outputs_plus_abort (world : World) (full : List Bool)
    (fuel : Nat) (history : List RawTable) (stream : List Raw) :
    (run world full fuel history stream).tables.length =
      (run world full fuel history stream).outputs.length +
        (if (run world full fuel history stream).reason =
          StopReason.sampler then 1 else 0) := by
  induction fuel generalizing history stream with
  | zero =>
      cases chosen : nextTableSlot world full history <;>
        simp [run, chosen]
  | succ previous ih =>
      cases chosen : nextTableSlot world full history with
      | none => simp [run, chosen]
      | some slot =>
          by_cases enough : 256 ≤ stream.length
          · let table := rawWindow stream enough
            let draw := consume good 256 stream
            cases accepted : draw.1 with
            | none => simp [run, chosen, enough, draw, accepted]
            | some output =>
                have tail := ih (history ++ [table]) draw.2.1
                simpa [run, chosen, enough, table, draw, accepted,
                  Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]
                  using congrArg Nat.succ tail
          · simp [run, chosen, enough]

noncomputable def completedPoints (report : Report) : List Point :=
  (report.tables.take report.outputs.length).map
    sampledPoint

theorem completed_points_length (report : Report)
    (bounded : report.outputs.length ≤ report.tables.length) :
    (completedPoints report).length = report.outputs.length := by
  simp [completedPoints, List.length_take, Nat.min_eq_left bounded]

noncomputable def pointOfAcceptedRaw (raw : Raw) : Point :=
  if h : raw.val < Cryptopals.Fault66UniformScalarSampler.scalarBound then
    scalarPoint ⟨raw.val, h⟩
  else 0

theorem sampled_point_eq_of_selected (table : RawTable) (raw : Raw)
    (selected : chosenRaw table = some raw) :
    sampledPoint table = pointOfAcceptedRaw raw := by
  have good := chosen_raw_good table raw selected
  unfold pointOfAcceptedRaw
  split_ifs with h
  · have keyEq : sampledKey table =
        (⟨raw.val, h⟩ : Fin Cryptopals.Fault66UniformScalarSampler.scalarBound) :=
      Fin.ext (sampled_key_matches_first_good table raw selected)
    exact congrArg scalarPoint keyEq
  · exact False.elim (h good)

theorem completed_points_match_outputs
    (world : World) (full : List Bool) (fuel : Nat)
    (history : List RawTable) (stream : List Raw) :
    List.Forall₂ (fun point raw => point = pointOfAcceptedRaw raw)
      (completedPoints (run world full fuel history stream))
      (run world full fuel history stream).outputs := by
  have lift {tables : List RawTable} {outputs : List Raw}
      (paired : List.Forall₂
        (fun table raw => chosenRaw table = some raw) tables outputs) :
      List.Forall₂ (fun point raw => point = pointOfAcceptedRaw raw)
        (tables.map sampledPoint) outputs := by
    induction paired with
    | nil => exact .nil
    | @cons table raw tables outputs selected _ ih =>
        exact .cons (sampled_point_eq_of_selected table raw selected) ih
  exact lift (run_successful_prefix_matches_outputs
    world full fuel history stream)

private theorem step_candidate_count
    (target : Nat → Point → Option Bool)
    (observe : Nat → Point → Bool)
    (state : PointAccum) (point : Point) :
    (step target observe state point).candidates = state.candidates + 1 := by
  cases classified : target state.stage point with
  | none => simp [step, classified]
  | some bit =>
      cases accepted : observe state.stage point <;>
        simp [step, classified, accepted]

private theorem folded_candidate_count
    (target : Nat → Point → Option Bool)
    (observe : Nat → Point → Bool)
    (points : List Point) (state : PointAccum) :
    (points.foldl (step target observe) state).candidates =
      state.candidates + points.length := by
  induction points generalizing state with
  | nil => simp
  | cons point rest ih =>
      simp only [List.foldl_cons, List.length_cons]
      rw [ih, step_candidate_count]
      omega

theorem completed_candidate_count_eq_outputs
    (world : World) (full : List Bool) (fuel : Nat)
    (history : List RawTable) (stream : List Raw)
    (base publicPoint : Point) :
    (streamScalarResult
      (Cryptopals.Fault66FirstMissingActual.actualTarget world full)
      (Cryptopals.Fault66FirstMissingActual.actualObserve world full)
      base publicPoint
      (completedPoints (run world full fuel history stream))).2.1 =
      (run world full fuel history stream).outputs.length := by
  have count := run_tables_eq_outputs_plus_abort
    world full fuel history stream
  have bounded : (run world full fuel history stream).outputs.length ≤
      (run world full fuel history stream).tables.length := by omega
  simp only [streamScalarResult]
  rw [folded_candidate_count]
  simpa using completed_points_length
    (run world full fuel history stream) bounded

theorem completed_points_eq_raw_points_of_no_sampler
    (world : World) (full : List Bool) (fuel : Nat)
    (history : List RawTable) (stream : List Raw)
    (clean : (run world full fuel history stream).reason ≠
      StopReason.sampler) :
    completedPoints (run world full fuel history stream) =
      (rawSummary (run world full fuel history stream)).points := by
  have count := run_tables_eq_outputs_plus_abort world full fuel history stream
  have equalLength :
      (run world full fuel history stream).tables.length =
        (run world full fuel history stream).outputs.length := by
    simpa [clean] using count
  simp [completedPoints, rawSummary, ← equalLength]

noncomputable def completedHostResult (world : World) (full : List Bool)
    (base publicPoint : Point) (report : Report) : Option Nat :=
  if report.reason = StopReason.sampler then none else
    (streamScalarResult (Cryptopals.Fault66FirstMissingActual.actualTarget world full)
      (Cryptopals.Fault66FirstMissingActual.actualObserve world full)
      base publicPoint (completedPoints report)).1

theorem completed_host_result_eq_stopped (world : World)
    (full : List Bool) (base publicPoint : Point)
    (fuel : Nat) (history : List RawTable) (stream : List Raw) :
    completedHostResult world full base publicPoint
        (run world full fuel history stream) =
      stoppedHostResult world full base publicPoint
        (rawSummary (run world full fuel history stream)) := by
  by_cases abort : (run world full fuel history stream).reason =
      StopReason.sampler
  · simp [completedHostResult, stoppedHostResult, rawSummary, abort]
  · have points := completed_points_eq_raw_points_of_no_sampler
      world full fuel history stream abort
    simp only [completedHostResult, stoppedHostResult, rawSummary,
      replayedResult, abort, ↓reduceIte]
    exact congrArg (fun points =>
      (streamScalarResult
        (Cryptopals.Fault66FirstMissingActual.actualTarget world full)
        (Cryptopals.Fault66FirstMissingActual.actualObserve world full)
        base publicPoint points).1) points

theorem completed_host_wrong_or_missing_at_most_target
    [Fintype World] [Nonempty World]
    [MeasurableSpace RawSource] [MeasurableSingletonClass RawSource]
    [MeasurableSpace IndexedSource]
    [MeasurableSingletonClass IndexedSource]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (length : full.length = 124)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (base publicPoint : Point) (secret : Nat)
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1
      (expectedBits (bitAt full) 123 0) +
        (if bitAt full 123 then 1 else 0)) :
    (uniformOn (Set.univ : Set RawSource)).real
      {source | completedHostResult source.2 full base publicPoint
        (run source.2 full requests [] source.1.val) ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  have baseBound := causal_raw_wrong_or_missing_at_most_target_uniform
    templates full length templateKnown templateFull
    base publicPoint secret nonzero given encoded
  simpa only [completed_host_result_eq_stopped] using baseBound

theorem host_wrong_or_missing_of_completed_agreement
    [Fintype World] [Nonempty World]
    [MeasurableSpace RawSource] [MeasurableSingletonClass RawSource]
    [MeasurableSpace IndexedSource]
    [MeasurableSingletonClass IndexedSource]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (length : full.length = 124)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (base publicPoint : Point) (secret : Nat)
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1
      (expectedBits (bitAt full) 123 0) +
        (if bitAt full 123 then 1 else 0))
    (hostResult : RawSource → Option Nat)
    (agrees : ∀ source : RawSource,
      hostResult source = completedHostResult source.2 full base publicPoint
        (run source.2 full requests [] source.1.val)) :
    (uniformOn (Set.univ : Set RawSource)).real
      {source | hostResult source ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  have bound := completed_host_wrong_or_missing_at_most_target
    templates full length templateKnown templateFull
    base publicPoint secret nonzero given encoded
  simpa only [agrees] using bound

end Cryptopals.Fault66RawCompletedCandidates
