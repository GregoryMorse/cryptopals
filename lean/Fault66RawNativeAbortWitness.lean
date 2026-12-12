import Fault66CausalTranscriptMass
import Fault66AbortOverapprox

set_option autoImplicit false
set_option Elab.async false

/-! A reached sampler-abort table is represented at one reserved slot of an
    indexed replay. Thus the already budgeted sampler event contains it. -/
namespace Cryptopals.Fault66RawNativeAbortWitness

open Cryptopals.Fault66CausalRawRun
open Cryptopals.Fault66CausalTranscriptMass
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66AbortOverapprox
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.FiniteAdaptiveTranscriptEvent

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Source := (Fin requests → RawTable) × World

theorem sampler_raw_run_has_exhausted_indexed_witness
    (world : World) (full : List Bool)
    (fuel : Nat) (stream : List Raw)
    (aborted : (run world full fuel [] stream).reason =
      StopReason.sampler) :
    ∃ assigned : Fin requests → RawTable,
      (requestedSlots (finiteNext world full) []
        (run world full fuel [] stream).tables).map assigned =
          (run world full fuel [] stream).tables ∧
      (assigned, world) ∈ samplerExhaustion
        (fun slot (sample : Source) => sample.1 slot) := by
  let report := run world full fuel [] stream
  obtain ⟨before, failed, split, rejected, _⟩ :=
    run_sampler_has_first_exhausted_table world full fuel [] stream aborted
  let fallback : Nat → RawTable := fun _ _ => 0
  obtain ⟨assigned, mapped⟩ := raw_run_transcript_has_indexed_assignment
    world full fallback fuel stream
  have failedMem : failed ∈ report.tables := by
    change failed ∈ (run world full fuel [] stream).tables
    rw [split]
    simp
  have imageMem : failed ∈
      (requestedSlots (finiteNext world full) [] report.tables).map
        assigned := by
    rw [mapped]
    exact failedMem
  obtain ⟨slot, _, slotEq⟩ := List.mem_map.mp imageMem
  have exhausted : chosenRaw (assigned slot) = none := by
    simpa [slotEq] using rejected
  refine ⟨assigned, mapped, ?_⟩
  exact exhausted_slot_mem_sampler_event
    (fun slot (sample : Source) => sample.1 slot)
    (assigned, world) slot exhausted

end Cryptopals.Fault66RawNativeAbortWitness
