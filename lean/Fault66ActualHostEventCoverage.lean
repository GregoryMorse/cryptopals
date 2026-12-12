import Fault66ActualReachedWeightedLaw
import Fault66ActualEmptyValidPath
import Fault66FirstMissingObservedFrame
import Fault66ValidPathFrameTransfer

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Deterministic coverage of the modeled host result under the actual
source-dependent global frames. A first failed scan is charged to the
observed-state reached-stage event; sampler aborts are charged separately. -/
namespace Cryptopals.Fault66ActualHostEventCoverage

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66BoundedStageControl
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectStageEvent
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66ActualReachedWeightedLaw
open Cryptopals.Fault66ActualEmptyValidPath
open Cryptopals.Fault66FirstMissingActual
open Cryptopals.Fault66FirstMissingObservedFrame
open Cryptopals.Fault66ValidPathFrameTransfer
open Cryptopals.Fault66ObservedStateFrame
open Cryptopals.Fault66ActualObservedPriorTranscript
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66ActualGoodPairChild
open Cryptopals.Fault66PostLeadingBits
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev Source := RawSource × World
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

noncomputable def idealHostResult
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (samplerFailed : Source → Bool)
    (base publicPoint : Point) (source : Source) : Option Nat :=
  modeledHostResult samplerFailed
    (fun sample => actualLazyPoints templates full sample.1 sample.2)
    (fun sample => actualTarget sample.2 full)
    (fun sample => actualObserve sample.2 full)
    base publicPoint source

theorem ideal_host_failure_covered
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (length : full.length = 124)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (samplerFailed : Source → Bool)
    (abortCovered : ∀ source, samplerFailed source = true →
      source ∈ samplerExhaustion
        (fun index (sample : Source) => sample.1 index))
    (base publicPoint : Point) (secret : Nat)
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1
      (expectedBits (bitAt full) 123 0) +
        (if bitAt full 123 then 1 else 0)) :
    {source : Source | idealHostResult templates full samplerFailed
      base publicPoint source ≠ some secret} ⊆
      (⋃ stage : Fin 123,
        ⋃ state : PriorTraceState stage,
          stageFailure (observedFrame templates full stage state)
            (observedReachedSet templates full stage state)) ∪
        samplerExhaustion
          (fun index (sample : Source) => sample.1 index) := by
  intro source bad
  change idealHostResult templates full samplerFailed base publicPoint
    source ≠ some secret at bad
  by_cases failed : samplerFailed source = true
  · exact Or.inr (abortCovered source failed)
  · have clear : samplerFailed source = false := by
      cases h : samplerFailed source <;> simp_all
    have scannerBad : recoverScalar
        (actualLazyPoints templates full source.1 source.2)
        (actualTarget source.2 full)
        (actualObserve source.2 full)
        base publicPoint ≠ some secret := by
      simpa only [idealHostResult, modeledHostResult, clear,
        Bool.false_eq_true, ↓reduceIte] using bad
    obtain ⟨stage, reached, empty⟩ :=
      bad_actual_scanner_has_reached_first_empty_stage
        templates full length source.1 source.2
        base publicPoint secret nonzero given encoded scannerBad
    let state := actualObservedPrior templates full stage
      source.1 source.2
    let trace := actualTrace templates full source.1 source.2 stage
    have frameAgree : ∀ segment, segment.length < attempts →
        (∃ tail, trace = segment ++ tail) →
        observedFrame templates full stage state segment =
          (actualFrames templates full source.1 source.2) stage
            segment := by
      intro segment within ⟨tail, segmentEq⟩
      exact observed_frame_eq_actual_at_first_empty_prefix
        templates full source.1 source.2 stage segment tail
        within reached segmentEq
    have validActual := actual_empty_scan_valid_path
      templates full templateKnown templateFull source.1 source.2
      stage empty
    have validObserved : ValidPath
        (choices (observedFrame templates full stage state))
        (keep (observedFrame templates full stage state))
        attempts [] trace :=
      valid_path_transfer
        ((actualFrames templates full source.1 source.2) stage)
        (observedFrame templates full stage state)
        trace frameAgree attempts [] trace (by simp) (by simp)
        validActual
    have terminal : source ∈ observedReachedSet templates full stage
        state trace := ⟨reached, rfl⟩
    have inStage : source ∈ stageFailure
        (observedFrame templates full stage state)
        (observedReachedSet templates full stage state) := by
      exact valid_path_reaches_failure
        (choices (observedFrame templates full stage state))
        (keep (observedFrame templates full stage state))
        (observedReachedSet templates full stage state)
        source attempts [] trace validObserved terminal
    exact Or.inl (Set.mem_iUnion.mpr
      ⟨stage, Set.mem_iUnion.mpr ⟨state, inStage⟩⟩)

theorem ideal_host_wrong_or_missing_at_most_target
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (length : full.length = 124)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (drawLaw : ∀ index : Fin requests,
      HasLaw (fun source : Source => source.1 index)
        (uniformOn (Set.univ : Set RawTable))
        (uniformOn (Set.univ : Set Source)))
    (samplerFailed : Source → Bool)
    (abortCovered : ∀ source, samplerFailed source = true →
      source ∈ samplerExhaustion
        (fun index (sample : Source) => sample.1 index))
    (base publicPoint : Point) (secret : Nat)
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1
      (expectedBits (bitAt full) 123 0) +
        (if bitAt full 123 then 1 else 0)) :
    (uniformOn (Set.univ : Set Source)).real
      {source | idealHostResult templates full samplerFailed
        base publicPoint source ≠ some secret} ≤
      (1 : ℝ) / 2 ^ 128 := by
  exact actual_reached_wrong_or_missing_at_most_target
    templates full templateKnown templateFull drawLaw
    {source | idealHostResult templates full samplerFailed
      base publicPoint source ≠ some secret}
    (ideal_host_failure_covered templates full length templateKnown
      templateFull samplerFailed abortCovered base publicPoint
      secret nonzero given encoded)

end Cryptopals.Fault66ActualHostEventCoverage
