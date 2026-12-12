import Fault66ConcreteTemplates
import Fault66CausalRawBoundUniform

set_option autoImplicit false
set_option Elab.async false

/-! The 125-bit sequential raw-word result with the stage frames explicitly
    constructed from the admitted secret bits. The probability space is the
    finite uniform raw tape and ideal fault-output function. -/
namespace Cryptopals.Fault66ConcreteFullWidthResult

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66PostLeadingBits
open Cryptopals.Fault66CausalResultLaw
open Cryptopals.Fault66CausalOrderedFill
open Cryptopals.Fault66CausalRawBoundUniform
open Cryptopals.Fault66ConcreteTemplates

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

theorem full_width_wrong_or_missing_at_most_target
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
        (if bitAt full 123 then 1 else 0)) :
    (uniformOn (Set.univ : Set RawSource)).real
      {source | stoppedHostResult source.2 full base publicPoint
        (rawSummary (Cryptopals.Fault66CausalRawRun.run source.2
          full requests [] source.1.val)) ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  exact causal_raw_wrong_or_missing_at_most_target_uniform
    (templates full length canonical) full length
    (templates_known full length canonical)
    (templates_full full length canonical)
    base publicPoint secret nonzero given encoded

end Cryptopals.Fault66ConcreteFullWidthResult
