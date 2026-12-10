import Fault66IndexedHostPremises
import Fault66DirectHostResult

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Conditional full-result theorem for the exact indexed sampled trace and
point list. The weighted reached-history source law and native Python/C#
mapping remain explicit premises. -/
namespace Cryptopals.Fault66IndexedModeledHostResult

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectWeightedStageEvent
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66DirectHostResult
open Cryptopals.Fault66PostLeadingBits

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem indexed_modeled_host_failure_at_most_target
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World)
    (weightedLaw : ∀ stage,
      WeightedLaw P (frames stage)
        (prefixEvent
          (fun run => indexedTrace frames draws worlds run stage)))
    (drawLaw : ∀ index, HasLaw (draws index)
      (uniformOn (Set.univ : Set RawTable)) P)
    (samplerFailed : Ω → Bool)
    (fullBits : List Bool) (length : fullBits.length = 124)
    (base publicPoint : Point) (secret : Nat)
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1
      (expectedBits (bitAt fullBits) 123 0) +
        (if bitAt fullBits 123 then 1 else 0))
    (samplerEventEq : ∀ run, samplerFailed run = true ↔
      run ∈ samplerExhaustion draws)
    (frameKnown : ∀ (stage : Fin 123) history,
      (frames stage history).known = fullBits.take stage.val)
    (frameBits : ∀ (stage : Fin 123) history,
      fullBits = Cryptopals.Fault66SourceTrialBridge.fullBits
        (frames stage history)) :
    P.real {run | modeledHostResult samplerFailed
      (indexedPoints frames draws worlds)
      (stageTarget (fun run => faultOf (worlds run))
        (fun index => fullBits.take index))
      (stageObserve (fun run => faultOf (worlds run)) fullBits)
      base publicPoint run ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  apply modeled_host_failure_at_most_target P frames
    (fun stage history =>
      prefixEvent (fun run => indexedTrace frames draws worlds run stage)
        history)
    weightedLaw draws drawLaw samplerFailed
    (indexedPoints frames draws worlds)
    (indexedTrace frames draws worlds)
    (indexedPointOf draws)
    (fun run => faultOf (worlds run))
    fullBits length base publicPoint secret nonzero given encoded
    samplerEventEq frameKnown frameBits
  · intro run stage _clear _empty
    exact indexed_trace_realized frames draws worlds run stage
  · intro run stage _clear _empty
    exact indexed_points_at_stage frames draws worlds run stage
  · intro run stage _clear
    exact indexed_trace_terminal frames draws worlds run stage

end Cryptopals.Fault66IndexedModeledHostResult
