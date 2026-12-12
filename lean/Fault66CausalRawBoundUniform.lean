import Fault66CausalRawBound
import FiniteUniformIndexedCoordinate

set_option autoImplicit false
set_option Elab.async false
set_option linter.style.haveILetI false

/-! Remove the indexed-coordinate-law premise from the sequential raw-word
    result bound: it follows from the uniform finite product source itself. -/
namespace Cryptopals.Fault66CausalRawBoundUniform

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66PostLeadingBits
open Cryptopals.Fault66CausalResultLaw
open Cryptopals.Fault66CausalOrderedFill
open Cryptopals.Fault66CausalRawBound
open Cryptopals.FiniteUniformIndexedCoordinate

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

theorem causal_raw_wrong_or_missing_at_most_target_uniform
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
      {source | stoppedHostResult source.2 full base publicPoint
        (rawSummary (Cryptopals.Fault66CausalRawRun.run source.2
          full requests [] source.1.val)) ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  haveI : Nonempty (Fin requests) :=
    ⟨⟨0, by
      change 0 < Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
      rw [Cryptopals.Fault66AdaptiveHazardBudget.allocated_trials_exact]
      decide⟩⟩
  haveI : Nonempty RawTable := by infer_instance
  have drawLaw : ∀ index : Fin requests,
      HasLaw (fun source : IndexedSource => source.1 index)
        (uniformOn (Set.univ : Set RawTable))
        (uniformOn (Set.univ : Set IndexedSource)) := by
    intro index
    exact uniform_indexed_coordinate_law index
  exact causal_raw_wrong_or_missing_at_most_target
    templates full length templateKnown templateFull drawLaw
    base publicPoint secret nonzero given encoded

end Cryptopals.Fault66CausalRawBoundUniform
