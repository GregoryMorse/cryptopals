import Fault66ConcreteFullWidthResult

set_option autoImplicit false
set_option Elab.async false

/-! Complete sequential raw-source result under two explicit host-path
    contracts. These contracts are the source review boundary for Python/C#. -/
namespace Cryptopals.Fault66ConcreteHostTransfer

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66PostLeadingBits
open Cryptopals.Fault66CausalResultLaw
open Cryptopals.Fault66CausalOrderedFill
open Cryptopals.Fault66CausalRawRun
open Cryptopals.Fault66ConcreteTemplates
open Cryptopals.Fault66ConcreteFullWidthResult

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev Raw := Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTape :=
  Cryptopals.FirstAcceptedSpliceSequence.Tape Raw (256 * requests)
private abbrev RawSource := RawTape × World
private abbrev RawTable := Fin 256 → Raw
private abbrev IndexedSource := (Fin requests → RawTable) × World

theorem full_width_host_wrong_or_missing_at_most_target
    [Fintype World] [Nonempty World]
    [MeasurableSpace RawSource] [MeasurableSingletonClass RawSource]
    [MeasurableSpace IndexedSource]
    [MeasurableSingletonClass IndexedSource]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (full : List Bool) (length : full.length = 124)
    (canonical : coefficient 1 full <
      Cryptopals.ConcreteCurve.challenge60Order)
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
  simpa only [hostEq] using
    full_width_wrong_or_missing_at_most_target full length canonical
      base publicPoint secret nonzero given encoded

end Cryptopals.Fault66ConcreteHostTransfer
