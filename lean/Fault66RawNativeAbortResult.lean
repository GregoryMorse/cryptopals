import Fault66RawNativeAbortWitness
import Fault66ActualNativeResult

set_option autoImplicit false
set_option Elab.async false

/-! A reached raw sampler exhaustion is represented in the indexed source.
    The source-shaped native host therefore returns no scalar on that source. -/
namespace Cryptopals.Fault66RawNativeAbortResult

open Cryptopals.Fault66CausalRawRun
open Cryptopals.Fault66RawNativeAbortWitness
open Cryptopals.Fault66ActualNativeResult
open Cryptopals.Fault66ActualSourceResultTransfer
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev RawTable := Fin 256 → Raw
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Source := (Fin requests → RawTable) × World

theorem sampler_raw_run_has_native_abort_result_witness
    (templates : Fin 123 → List Nat → SourceFrame)
    (world : World) (full : List Bool)
    (fuel : Nat) (stream : List Raw)
    (base publicPoint : Point)
    (aborted : (run world full fuel [] stream).reason =
      StopReason.sampler) :
    ∃ assigned : Fin requests → RawTable,
      (assigned, world) ∈ samplerExhaustion
        (fun slot (sample : Source) => sample.1 slot) ∧
      actualNativeHostResult templates full base publicPoint
        (assigned, world) = none := by
  obtain ⟨assigned, _, exhausted⟩ :=
    sampler_raw_run_has_exhausted_indexed_witness
      world full fuel stream aborted
  refine ⟨assigned, exhausted, ?_⟩
  have abortTrue : syntheticAbort (assigned, world) = true := by
    classical
    simp [syntheticAbort, exhausted]
  simp [actualNativeHostResult, abortTrue]

end Cryptopals.Fault66RawNativeAbortResult
