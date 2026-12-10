import Fault66DirectSampledTrace
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A bounded candidate loop uses the preassigned raw table at the slot
indexed by stage and the number of earlier candidates at that stage. -/
namespace Cryptopals.Fault66IndexedRawTrace

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectRecordedPath
open Cryptopals.Fault66DirectConsumedPath
open Cryptopals.Fault66SamplerExhaustionBudget
open Cryptopals.Fault66SourceEventTotal

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample

noncomputable def slotTable {Ω : Type*}
    (draws : Fin requests → Ω → RawTable) (stage : Fin 123)
    (history : List Nat) (run : Ω) : RawTable :=
  if short : history.length < attempts then
    draws (slot stage ⟨history.length, short⟩) run
  else fun _ => 0

theorem slot_table_key_eq_sampled {Ω : Type*}
    (draws : Fin requests → Ω → RawTable) (stage : Fin 123)
    (history : List Nat) (run : Ω)
    (short : history.length < attempts) :
    sampledKey (slotTable draws stage history run) =
      sampledKeys draws run stage history := by
  simp only [slotTable, sampledKeys, short, dite_true]

theorem bounded_slot_trace_eq_sampled {Ω : Type*}
    (frames : List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable) (run : Ω)
    (stage : Fin 123) (world : World)
    (remaining : Nat) (history : List Nat)
    (bounded : history.length + remaining = attempts) :
    hostTrace frames
      (fun past => sampledKey (slotTable draws stage past run))
      world remaining history =
    hostTrace frames (sampledKeys draws run stage)
      world remaining history := by
  induction remaining generalizing history with
  | zero => simp only [hostTrace]
  | succ previous ih =>
      have short : history.length < attempts := by omega
      have keyEq := slot_table_key_eq_sampled
        draws stage history run short
      let index := hostIndex (frames history)
        (sampledKeys draws run stage history) world
      change
        (hostIndex (frames history)
          (sampledKey (slotTable draws stage history run)) world).val ::
            hostTrace frames
              (fun past => sampledKey (slotTable draws stage past run))
              world previous
              (history ++ [(hostIndex (frames history)
                (sampledKey (slotTable draws stage history run)) world).val]) =
        index.val :: hostTrace frames (sampledKeys draws run stage)
          world previous (history ++ [index.val])
      rw [keyEq]
      apply congrArg (List.cons index.val)
      apply ih
      simp only [List.length_append, List.length_singleton]
      omega

theorem full_slot_trace_eq_sampled {Ω : Type*}
    (frames : List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable) (run : Ω)
    (stage : Fin 123) (world : World) :
    hostTrace frames
      (fun past => sampledKey (slotTable draws stage past run))
      world attempts [] =
    hostTrace frames (sampledKeys draws run stage)
      world attempts [] := by
  exact bounded_slot_trace_eq_sampled frames draws run stage world
    attempts [] (by simp)

/-- A nonexhausted indexed table returns the same nonzero scalar that the
bounded first-accepted-word sampler reports to the host. -/
theorem reached_slot_scalar {Ω : Type*}
    (draws : Fin requests → Ω → RawTable) (run : Ω)
    (notExhausted : run ∉ samplerExhaustion draws)
    (stage : Fin 123) (history : List Nat)
    (short : history.length < attempts) :
    ∃ raw : Fin (2 * 2 ^ 124),
      chosenRaw (slotTable draws stage history run) = some raw ∧
        (sampledKey (slotTable draws stage history run)).val + 1 =
          raw.val + 1 := by
  obtain ⟨raw, chosen, scalar⟩ :=
    successful_sampled_candidate draws run notExhausted
      stage history short
  refine ⟨raw, ?_, ?_⟩
  · simpa only [slotTable, short, dite_true] using chosen
  · rw [slot_table_key_eq_sampled draws stage history run short]
    exact scalar

/-- The slot-indexed bounded tape satisfies the recorded source-choice
realization used by the direct host failure-coverage theorem. -/
theorem full_slot_trace_realized {Ω : Type*}
    (frames : List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable) (run : Ω)
    (stage : Fin 123) (world : World) :
    RecordedRealization frames
      (hostPoint (sampledKeys draws run stage)) (faultOf world)
      attempts []
      (hostTrace frames
        (fun past => sampledKey (slotTable draws stage past run))
        world attempts []) := by
  rw [full_slot_trace_eq_sampled frames draws run stage world]
  exact sampled_trace_realized (fun _ => frames) draws run
    stage world attempts []

end Cryptopals.Fault66IndexedRawTrace
