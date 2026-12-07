import Fault66DirectHostCoverage
import Fault66DirectTotalEvent

set_option autoImplicit false
set_option Elab.async false

/-! Complete conditional 125-bit result for the directly indexed,
consumed-choice host model. Failure coverage follows from the actual
classifier/victim semantics and recorded consumed choices. Uniform raw-word
tables and the reached-history choice law remain explicit hypotheses. -/
namespace Cryptopals.Fault66DirectHostResult

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectRecordedPath
open Cryptopals.Fault66DirectConsumedPath
open Cryptopals.Fault66DirectHostCoverage
open Cryptopals.Fault66DirectTotalEvent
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

theorem modeled_host_failure_at_most_target
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (frames : Fin 123 → List Nat → SourceFrame)
    (reached : Fin 123 → List Nat → Set Ω)
    (choiceLaw : ∀ stage history
      (choice : Fin (choices (frames stage) history)),
      P.real (reached stage (history ++ [choice.val])) ≤
        P.real (reached stage history) /
          (choices (frames stage) history : ℝ))
    (draws : Fin requests → Ω → RawTable)
    (drawLaw : ∀ index, HasLaw (draws index)
      (uniformOn (Set.univ : Set RawTable)) P)
    (samplerFailed : Ω → Bool)
    (points : Ω → Nat → List Point)
    (trace : Ω → Fin 123 → List Nat)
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
      points ω stage.val = pathPoints (pointOf ω stage) [] (trace ω stage))
    (terminal : ∀ ω (stage : Fin 123), samplerFailed ω = false →
      ω ∈ reached stage (trace ω stage)) :
    P.real {ω | modeledHostResult samplerFailed points
      (stageTarget fault (fun index => fullBits.take index))
      (stageObserve fault fullBits) base publicPoint ω ≠ some secret} ≤
        (1 : ℝ) / 2 ^ 128 := by
  apply Cryptopals.Fault66DirectTotalEvent.wrong_or_missing_at_most_target
    P frames reached choiceLaw draws drawLaw
  exact Cryptopals.Fault66DirectHostCoverage.modeled_host_failure_covered
    frames reached (samplerExhaustion draws) samplerFailed
    points trace pointOf fault fullBits length base publicPoint secret
    nonzero given encoded samplerEventEq frameKnown frameBits
    realizedAtEmpty pointsEqAtEmpty terminal

end Cryptopals.Fault66DirectHostResult
