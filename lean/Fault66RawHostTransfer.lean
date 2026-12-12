import Fault66CausalRawBound

set_option autoImplicit false
set_option Elab.async false

/-! The exact contract needed to apply the complete sequential raw-word
    probability theorem to an external host implementation. The host must
    return no result on an exhausted reached sampler and agree with the
    causal point-stream result on every other terminal path. Source-code
    review and paired tests are separate evidence for that contract. -/
namespace Cryptopals.Fault66RawHostTransfer

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66PostLeadingBits
open Cryptopals.Fault66CausalResultLaw
open Cryptopals.Fault66CausalOrderedFill
open Cryptopals.Fault66CausalRawRun
open Cryptopals.Fault66CausalRawBound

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

theorem raw_host_wrong_or_missing_at_most_target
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
    (drawLaw : ∀ index : Fin requests,
      HasLaw (fun source : IndexedSource => source.1 index)
        (uniformOn (Set.univ : Set RawTable))
        (uniformOn (Set.univ : Set IndexedSource)))
    (base publicPoint : Point) (secret : Nat)
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1
      (expectedBits (bitAt full) 123 0) +
        (if bitAt full 123 then 1 else 0))
    (hostResult : RawSource → Option Nat)
    (onSampler : ∀ source : RawSource,
      (rawSummary (run source.2 full requests [] source.1.val)).reason =
        StopReason.sampler → hostResult source = none)
    (onController : ∀ source : RawSource,
      (rawSummary (run source.2 full requests [] source.1.val)).reason ≠
        StopReason.sampler →
      hostResult source =
        (replayedResult source.2 full base publicPoint
          (rawSummary (run source.2 full requests [] source.1.val))).1) :
    (uniformOn (Set.univ : Set RawSource)).real
      {source | hostResult source ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  have hostEq (source : RawSource) :
      hostResult source =
        stoppedHostResult source.2 full base publicPoint
          (rawSummary (run source.2 full requests [] source.1.val)) := by
    by_cases abort :
      (rawSummary (run source.2 full requests [] source.1.val)).reason =
        StopReason.sampler
    · rw [onSampler source abort]
      simp [stoppedHostResult, abort]
    · rw [onController source abort]
      simp [stoppedHostResult, abort]
  have modelBound := causal_raw_wrong_or_missing_at_most_target
    templates full length templateKnown templateFull drawLaw
    base publicPoint secret nonzero given encoded
  simpa only [hostEq] using modelBound

end Cryptopals.Fault66RawHostTransfer
