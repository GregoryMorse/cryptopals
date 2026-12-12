import Fault66BitEncoding
import Fault66ConcreteHostTransfer

set_option autoImplicit false
set_option Elab.async false

/-! The admitted 125-bit secret is exactly the leading-one coefficient of
    its 124 post-leading bits. The terminal encoding premise is now derived. -/
namespace Cryptopals.Fault66CanonicalHostResult

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66CausalResultLaw
open Cryptopals.Fault66CausalOrderedFill
open Cryptopals.Fault66CausalRawRun
open Cryptopals.Fault66BitEncoding
open Cryptopals.Fault66ConcreteFullWidthResult
open Cryptopals.Fault66ConcreteHostTransfer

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

theorem canonical_full_width_wrong_or_missing_at_most_target
    [Fintype World] [Nonempty World]
    [MeasurableSpace RawSource] [MeasurableSingletonClass RawSource]
    [MeasurableSpace IndexedSource]
    [MeasurableSingletonClass IndexedSource]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (full : List Bool) (length : full.length = 124)
    (canonical : coefficient 1 full <
      Cryptopals.ConcreteCurve.challenge60Order)
    (base publicPoint : Point) (nonzero : base ≠ 0)
    (given : publicPoint = coefficient 1 full • base) :
    (uniformOn (Set.univ : Set RawSource)).real
      {source | stoppedHostResult source.2 full base publicPoint
        (rawSummary (run source.2 full requests [] source.1.val)) ≠
          some (coefficient 1 full)} ≤
        (1 : ℝ) / 2 ^ 128 := by
  exact full_width_wrong_or_missing_at_most_target
    full length canonical base publicPoint (coefficient 1 full)
    nonzero given (full_width_encoding full length)

theorem canonical_full_width_host_wrong_or_missing_at_most_target
    [Fintype World] [Nonempty World]
    [MeasurableSpace RawSource] [MeasurableSingletonClass RawSource]
    [MeasurableSpace IndexedSource]
    [MeasurableSingletonClass IndexedSource]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (full : List Bool) (length : full.length = 124)
    (canonical : coefficient 1 full <
      Cryptopals.ConcreteCurve.challenge60Order)
    (base publicPoint : Point) (nonzero : base ≠ 0)
    (given : publicPoint = coefficient 1 full • base)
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
      {source | hostResult source ≠ some (coefficient 1 full)} ≤
        (1 : ℝ) / 2 ^ 128 := by
  exact full_width_host_wrong_or_missing_at_most_target
    full length canonical base publicPoint (coefficient 1 full)
    nonzero given (full_width_encoding full length)
    hostResult onSampler onController

end Cryptopals.Fault66CanonicalHostResult
