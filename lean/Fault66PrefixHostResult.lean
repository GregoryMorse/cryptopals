import Fault66DirectHostResult
import Fault66PrefixChildPartition

set_option autoImplicit false
set_option Elab.async false

/-! The conditional full-width host theorem with its reached event fixed to
the actual recorded prefix trace. The stage source premise is now only the
aggregate good-prefix mass; prefix partition and terminal membership are
proved from that trace. -/
namespace Cryptopals.Fault66PrefixHostResult

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectRecordedPath
open Cryptopals.Fault66DirectConsumedPath
open Cryptopals.Fault66DirectHostResult
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66DirectWeightedStageEvent
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66PostLeadingBits

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (1 * (2 * 2 ^ 124))
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem modeled_prefix_host_failure_at_most_target
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (frames : Fin 123 → List Nat → SourceFrame)
    (trace : Ω → Fin 123 → List Nat)
    (measurable : ∀ stage history,
      ∀ choice : Fin (choices (frames stage) history),
      MeasurableSet (prefixEvent (fun ω => trace ω stage)
        (history ++ [choice.val])))
    (goodTotal : ∀ stage history, history.length < attempts →
      P.real (prefixEvent (fun ω => trace ω stage) history) / 4097 ≤
        ∑ choice : Fin (choices (frames stage) history),
          if keep (frames stage) history choice.val then 0 else
            P.real (prefixEvent (fun ω => trace ω stage)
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
    (samplerEventEq : ∀ ω, samplerFailed ω = true ↔
      ω ∈ samplerExhaustion draws)
    (frameKnown : ∀ (stage : Fin 123) history,
      (frames stage history).known = fullBits.take stage.val)
    (frameBits : ∀ (stage : Fin 123) history,
      fullBits = Cryptopals.Fault66SourceTrialBridge.fullBits
        (frames stage history))
    (realizedAtEmpty : ∀ ω (stage : Fin 123),
      samplerFailed ω = false →
      scan (stageTarget fault (fun index => fullBits.take index)
          ω stage.val)
        (stageObserve fault fullBits ω stage.val)
        (points ω stage.val) = none →
      RecordedRealization (frames stage) (pointOf ω stage) (fault ω)
        attempts [] (trace ω stage))
    (pointsEqAtEmpty : ∀ ω (stage : Fin 123),
      samplerFailed ω = false →
      scan (stageTarget fault (fun index => fullBits.take index)
          ω stage.val)
        (stageObserve fault fullBits ω stage.val)
        (points ω stage.val) = none →
      points ω stage.val =
        pathPoints (pointOf ω stage) [] (trace ω stage)) :
    P.real {ω | modeledHostResult samplerFailed points
      (stageTarget fault (fun index => fullBits.take index))
      (stageObserve fault fullBits) base publicPoint ω ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  let reached : Fin 123 → List Nat → Set Ω :=
    fun stage history => prefixEvent (fun ω => trace ω stage) history
  have weighted : ∀ stage,
      WeightedLaw P (frames stage) (reached stage) := by
    intro stage
    exact source_prefix_weighted_of_good_total P (frames stage)
      (fun ω => trace ω stage) (measurable stage)
      (goodTotal stage)
  exact modeled_host_failure_at_most_target P frames reached weighted
    draws drawLaw samplerFailed points trace pointOf fault fullBits length
    base publicPoint secret nonzero given encoded samplerEventEq frameKnown
    frameBits realizedAtEmpty pointsEqAtEmpty
    (by
      intro ω stage _
      exact trace_terminal (fun outcome => trace outcome stage) ω)

end Cryptopals.Fault66PrefixHostResult
