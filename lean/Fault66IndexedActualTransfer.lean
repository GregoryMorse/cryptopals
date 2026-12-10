import Fault66IndexedLazyHostResult
import Fault66SyntheticAbortTransfer

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A conditional bound for an on-demand result that agrees with the indexed
Lean host on all clean reserved raw tables. Unvisited synthetic table
exhaustions may make the Lean model fail when the real host would succeed;
this only enlarges the model's bad event. -/
namespace Cryptopals.Fault66IndexedActualTransfer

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
open Cryptopals.Fault66IndexedLazyPoints
open Cryptopals.Fault66IndexedLazyHostResult
open Cryptopals.Fault66SyntheticAbortTransfer
open Cryptopals.Fault66PostLeadingBits

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

theorem indexed_actual_failure_under_clean_correspondence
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
        (frames stage history))
    (actualResult : Ω → Option Nat)
    (cleanAgreement : ∀ run, run ∉ samplerExhaustion draws →
      actualResult run = modeledHostResult samplerFailed
        (indexedLazyPoints frames draws worlds fullBits)
        (stageTarget (fun run => faultOf (worlds run))
          (fun index => fullBits.take index))
        (stageObserve (fun run => faultOf (worlds run)) fullBits)
        base publicPoint run) :
    P.real {run | actualResult run ≠ some secret} ≤
      (1 : ℝ) / 2 ^ 128 := by
  apply actual_failure_of_synthetic_abort P
    (samplerExhaustion draws) samplerFailed
    (indexedLazyPoints frames draws worlds fullBits)
    (stageTarget (fun run => faultOf (worlds run))
      (fun index => fullBits.take index))
    (stageObserve (fun run => faultOf (worlds run)) fullBits)
    base publicPoint actualResult secret ((1 : ℝ) / 2 ^ 128)
    samplerEventEq cleanAgreement
  exact indexed_lazy_host_failure_at_most_target P frames draws worlds
    weightedLaw drawLaw samplerFailed fullBits length base publicPoint
    secret nonzero given encoded samplerEventEq frameKnown frameBits

end Cryptopals.Fault66IndexedActualTransfer
