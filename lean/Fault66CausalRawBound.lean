import Fault66JointRawResultLaw
import Fault66IndexedSummaryJoin
import Fault66IndexedNativeBound
import FiniteUniformCardReal

set_option autoImplicit false
set_option Elab.async false

/-! Complete wrong-or-missing bound for the sequential raw-word *modeled*
    host, including bounded sampler exhaustion. The world is an ideal finite
    outcome function. Applying this to literal Python/C# and physical OS/SHA
    sources requires the separate host/source correspondence premises. -/
namespace Cryptopals.Fault66CausalRawBound

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66PostLeadingBits
open Cryptopals.Fault66CausalResultLaw
open Cryptopals.Fault66CausalOrderedFill
open Cryptopals.Fault66CausalStopEventTransport
open Cryptopals.Fault66JointRawResultLaw
open Cryptopals.Fault66IndexedSummaryJoin
open Cryptopals.Fault66IndexedNativeBound
open Cryptopals.FiniteUniformCardReal
open Cryptopals.FiniteAdaptiveTranscriptEvent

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

theorem causal_raw_wrong_or_missing_at_most_target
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
        (if bitAt full 123 then 1 else 0)) :
    (uniformOn (Set.univ : Set RawSource)).real
      {source | stoppedHostResult source.2 full base publicPoint
        (rawSummary (Cryptopals.Fault66CausalRawRun.run source.2
          full requests [] source.1.val)) ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  classical
  let rawBad : Set RawSource := {source |
    stoppedHostResult source.2 full base publicPoint
      (rawSummary (Cryptopals.Fault66CausalRawRun.run source.2
        full requests [] source.1.val)) ≠ some secret}
  let indexedBad : Set IndexedSource := {source |
    stoppedHostResult source.2 full base publicPoint
      (transcriptSummary source.2 full
        (observedFromOracle (stopAtExhaustion source.2 full)
          source.1 [] requests)) ≠ some secret}
  have fractions := joint_raw_stopped_host_bad_event_fraction_eq_indexed
    full base publicPoint (fun _ => fun _ => 0)
    (fun result => result ≠ some secret)
  have sourceEq :
      (uniformOn (Set.univ : Set RawSource)).real rawBad =
        (uniformOn (Set.univ : Set IndexedSource)).real indexedBad := by
    dsimp only [rawBad, indexedBad]
    rw [uniform_real_eq_card_ratio, uniform_real_eq_card_ratio]
    have ratioReal := congrArg (fun value : ℚ => (value : ℝ)) fractions
    simpa only [Rat.cast_div, Rat.cast_natCast] using ratioReal
  have subset : indexedBad ⊆
      {source : IndexedSource |
        Cryptopals.Fault66ActualNativeResult.actualNativeHostResult
          templates full base publicPoint source ≠ some secret} :=
    indexed_stopped_bad_subset_native_bad
      templates full base publicPoint secret
  have indexedBound := indexed_native_wrong_or_missing_at_most_target
    templates full length templateKnown templateFull drawLaw
    base publicPoint secret nonzero given encoded
  change (uniformOn (Set.univ : Set RawSource)).real rawBad ≤ _
  calc
    (uniformOn (Set.univ : Set RawSource)).real rawBad =
        (uniformOn (Set.univ : Set IndexedSource)).real indexedBad := sourceEq
    _ ≤ (uniformOn (Set.univ : Set IndexedSource)).real
          {source | Cryptopals.Fault66ActualNativeResult.actualNativeHostResult
            templates full base publicPoint source ≠ some secret} := by
        exact measureReal_mono subset
    _ ≤ (1 : ℝ) / 2 ^ 128 := indexedBound

end Cryptopals.Fault66CausalRawBound
