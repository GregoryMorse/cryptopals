import Fault66NativeIndexedLoop
import Fault66IndexedLazyHostResult

set_option autoImplicit false
set_option Elab.async false

/-! Connect the source-shaped counted loop to the finite-source whole-result
model. The point source, observations, and random-source laws remain explicit. -/
namespace Cryptopals.Fault66NativeModeledHostResult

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
open Cryptopals.Fault66NativeLoopSchedule
open Cryptopals.Fault66FullLoopCounts
open Cryptopals.Fault66PostLeadingBits

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

def nativeModeledHostResult {Ω : Type*} {G : Type}
    [AddCommGroup G] [DecidableEq G]
    (samplerFailed : Ω → Bool)
    (points : Ω → Nat → List G)
    (target : Ω → Nat → G → Option Bool)
    (observe : Ω → Nat → G → Bool)
    (base publicPoint : G) (run : Ω) : Option Nat :=
  if samplerFailed run then none else
    (nativeScalarResult (points run) (target run) (observe run)
      base publicPoint).1

theorem native_modeled_eq_modeled {Ω : Type*} {G : Type}
    [AddCommGroup G] [DecidableEq G]
    (samplerFailed : Ω → Bool)
    (points : Ω → Nat → List G)
    (target : Ω → Nat → G → Option Bool)
    (observe : Ω → Nat → G → Bool)
    (base publicPoint : G) (run : Ω) :
    nativeModeledHostResult samplerFailed points target observe
      base publicPoint run =
      modeledHostResult samplerFailed points target observe
        base publicPoint run := by
  simp only [nativeModeledHostResult, modeledHostResult,
    native_scalar_result_eq_counted,
    recover_scalar_with_counts_result]

theorem indexed_native_modeled_failure_at_most_target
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
    P.real {run | nativeModeledHostResult samplerFailed
      (indexedLazyPoints frames draws worlds fullBits)
      (stageTarget (fun run => faultOf (worlds run))
        (fun index => fullBits.take index))
      (stageObserve (fun run => faultOf (worlds run)) fullBits)
      base publicPoint run ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  simpa only [native_modeled_eq_modeled] using
    indexed_lazy_host_failure_at_most_target P frames draws worlds
      weightedLaw drawLaw samplerFailed fullBits length base publicPoint
      secret nonzero given encoded samplerEventEq frameKnown frameBits

end Cryptopals.Fault66NativeModeledHostResult
