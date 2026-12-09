import Fault66PartitionedPrefixMass
import Fault66PrefixHostResult

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A finite prior-state source certificate for one fixed frame family
supplies the entire good-prefix premise of the checked modeled-host result. The certificate asserts an
explicit conditional distribution for counted finite-source events; it does
not assert the target failure bound or SHA-256 independence. -/
namespace Cryptopals.Fault66PartitionedPrefixHostResult

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectRecordedPath
open Cryptopals.Fault66DirectConsumedPath
open Cryptopals.Fault66DirectHostResult
open Cryptopals.Fault66PrefixHostResult
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66MeasuredPrefixBridge
open Cryptopals.Fault66PartitionedPrefixMass
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66PostLeadingBits

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev requests := Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (1 * (2 * 2 ^ 124))
private abbrev attempts := Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

structure FixedFrameSourceCertificate
    {Ω : Type*} [MeasurableSpace Ω]
    (State : Fin 123 → List Nat → Type*)
    [∀ stage history, Fintype (State stage history)]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (frames : Fin 123 → List Nat → SourceFrame)
    (trace : Ω → Fin 123 → List Nat) where
  reached : ∀ stage history, State stage history → Set Ω
  countedGood : ∀ stage history, State stage history → Set Ω
  reachedDisjoint : ∀ stage history,
    Pairwise (fun first second =>
      Disjoint (reached stage history first) (reached stage history second))
  reachedMeasurable : ∀ stage history state,
    MeasurableSet (reached stage history state)
  goodMeasurable : ∀ stage history state,
    MeasurableSet (countedGood stage history state)
  goodSubset : ∀ stage history state,
    countedGood stage history state ⊆ reached stage history state
  reachedPartition : ∀ stage history,
    prefixEvent (fun run => trace run stage) history =
      ⋃ state, reached stage history state
  goodToChild : ∀ stage history,
    (⋃ state, countedGood stage history state) ⊆
      goodPrefix (fun run => trace run stage) history
        (fun choice : Fin (choices (frames stage) history) =>
          keep (frames stage) history choice.val)
  total : ∀ stage history, State stage history → Nat
  goodCount : ∀ stage history, State stage history → Nat
  totalPositive : ∀ stage history state, 0 < total stage history state
  countBound : ∀ stage history state,
    total stage history state ≤ 4097 * goodCount stage history state
  sourceLaw : ∀ stage history state,
    P.real (countedGood stage history state) =
      P.real (reached stage history state) *
        ((goodCount stage history state : ℝ) /
          total stage history state)

theorem certificate_good_total
    {Ω : Type*} [MeasurableSpace Ω]
    (State : Fin 123 → List Nat → Type*)
    [∀ stage history, Fintype (State stage history)]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (frames : Fin 123 → List Nat → SourceFrame)
    (trace : Ω → Fin 123 → List Nat)
    (certificate : FixedFrameSourceCertificate State P frames trace)
    (measurable : ∀ stage history,
      ∀ choice : Fin (choices (frames stage) history),
      MeasurableSet (prefixEvent (fun run => trace run stage)
        (history ++ [choice.val]))) :
    ∀ stage history, history.length < attempts →
      P.real (prefixEvent (fun run => trace run stage) history) / 4097 ≤
        ∑ choice : Fin (choices (frames stage) history),
          if keep (frames stage) history choice.val then 0 else
            P.real (prefixEvent (fun run => trace run stage)
              (history ++ [choice.val])) := by
  intro stage history _
  exact partitioned_prefix_success_mass P
    (fun run => trace run stage) history
    (fun choice : Fin (choices (frames stage) history) =>
      keep (frames stage) history choice.val)
    (certificate.reached stage history)
    (certificate.countedGood stage history)
    (certificate.reachedDisjoint stage history)
    (certificate.reachedMeasurable stage history)
    (certificate.goodMeasurable stage history)
    (certificate.goodSubset stage history)
    (certificate.reachedPartition stage history)
    (certificate.goodToChild stage history)
    (certificate.total stage history)
    (certificate.goodCount stage history)
    (certificate.totalPositive stage history)
    (certificate.countBound stage history)
    (certificate.sourceLaw stage history)
    (measurable stage history)

theorem modeled_fixed_frame_failure_of_partitioned_source
    {Ω : Type*} [MeasurableSpace Ω]
    (State : Fin 123 → List Nat → Type*)
    [∀ stage history, Fintype (State stage history)]
    (P : Measure Ω) [IsProbabilityMeasure P]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (frames : Fin 123 → List Nat → SourceFrame)
    (trace : Ω → Fin 123 → List Nat)
    (certificate : FixedFrameSourceCertificate State P frames trace)
    (measurable : ∀ stage history,
      ∀ choice : Fin (choices (frames stage) history),
      MeasurableSet (prefixEvent (fun run => trace run stage)
        (history ++ [choice.val])))
    (draws : Fin requests → Ω → RawTable)
    (drawLaw : ∀ index, HasLaw (draws index)
      (uniformOn (Set.univ : Set RawTable)) P)
    (samplerFailed : Ω → Bool)
    (points : Ω → Nat → List Point)
    (pointOf : Ω → Fin 123 → List Nat → Nat → Point)
    (fault : Ω → Point → Point → Bool)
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
    (realizedAtEmpty : ∀ run (stage : Fin 123),
      samplerFailed run = false →
      scan (stageTarget fault (fun index => fullBits.take index)
          run stage.val)
        (stageObserve fault fullBits run stage.val)
        (points run stage.val) = none →
      RecordedRealization (frames stage) (pointOf run stage) (fault run)
        attempts [] (trace run stage))
    (pointsEqAtEmpty : ∀ run (stage : Fin 123),
      samplerFailed run = false →
      scan (stageTarget fault (fun index => fullBits.take index)
          run stage.val)
        (stageObserve fault fullBits run stage.val)
        (points run stage.val) = none →
      points run stage.val =
        pathPoints (pointOf run stage) [] (trace run stage)) :
    P.real {run | modeledHostResult samplerFailed points
      (stageTarget fault (fun index => fullBits.take index))
      (stageObserve fault fullBits) base publicPoint run ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  exact modeled_prefix_host_failure_at_most_target P frames trace measurable
    (certificate_good_total State P frames trace certificate measurable)
    draws drawLaw samplerFailed points pointOf fault fullBits length
    base publicPoint secret nonzero given encoded samplerEventEq frameKnown
    frameBits realizedAtEmpty pointsEqAtEmpty

end Cryptopals.Fault66PartitionedPrefixHostResult
