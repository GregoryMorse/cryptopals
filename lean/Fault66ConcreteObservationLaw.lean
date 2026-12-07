import Fault66FiniteHostCoverage
import Fault66Classifier

set_option autoImplicit false
set_option Elab.async false

/-! Instantiate the bounded host scanner's sound-observation premise with
the actual classifier and full victim oracle. The bit decomposition is a
property of the fixed victim scalar, not a random-fault assumption. -/
namespace Cryptopals.Fault66ConcreteObservationLaw

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66AbstractTrialTree
open Cryptopals.Fault66SourceEventTotal

def stageTarget {Ω : Type*} {G : Type} [AddCommGroup G]
    (fault : Ω → G → G → Bool) (known : Nat → List Bool)
    (ω : Ω) (stage : Nat) (point : G) : Option Bool :=
  if stage < 123 then classify (fault ω) point (known stage) else none

def stageObserve {Ω : Type*} {G : Type} [AddCommGroup G]
    (fault : Ω → G → G → Bool) (fullBits : List Bool)
    (ω : Ω) (stage : Nat) (point : G) : Bool :=
  if stage < 123 then oracle (fault ω) point point fullBits else false

theorem source_observation_is_sound
    {Ω : Type*} {G : Type} [AddCommGroup G]
    (fault : Ω → G → G → Bool)
    (fullBits : List Bool)
    (known later : Nat → List Bool)
    (actual next : Nat → Bool)
    (decomposition : ∀ stage, stage < 123 →
      fullBits = known stage ++ actual stage :: next stage :: later stage) :
    ∀ ω stage point aimed,
      stageTarget fault known ω stage point = some aimed →
      stageObserve fault fullBits ω stage point = true →
      actual stage = !aimed := by
  intro ω stage point aimed targeted accepted
  by_cases active : stage < 123
  · have classified : classify (fault ω) point (known stage) =
        some aimed := by
      simpa [stageTarget, active] using targeted
    have clear : oracle (fault ω) point point
        (known stage ++ actual stage :: next stage :: later stage) =
        true := by
      simpa [stageObserve, active, decomposition stage active] using accepted
    exact classify_no_fault_recovers_bit (fault ω) point
      (known stage) (actual stage) aimed (next stage) (later stage)
      classified clear
  · simp [stageTarget, active] at targeted

private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (1 * (2 * 2 ^ 124))

/-- The conditional full-width event bound with the actual classifier and
victim oracle. The only remaining observational bridge is the recorded
source trace; classifier soundness is proved above. -/
theorem source_host_failure_at_most_target
    {Ω : Type*} {G : Type} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    [AddCommGroup G] [DecidableEq G]
    (frames : Fin 123 → List Nat → SourceFrame)
    (reached : Fin 123 → List Nat → Set Ω)
    (choiceLaw : ∀ stage history
      (choice : Fin (choiceCount (sourceTrials (frames stage)) history)),
      P.real (reached stage (history ++ [choice.val])) ≤
        P.real (reached stage history) /
          (choiceCount (sourceTrials (frames stage)) history : ℝ))
    (draws : Fin requests → Ω → RawTable)
    (drawLaw : ∀ index, HasLaw (draws index)
      (uniformOn (Set.univ : Set RawTable)) P)
    (samplerFailed : Ω → Bool)
    (points : Ω → Nat → List G)
    (trace : Ω → Fin 123 → List Nat)
    (fault : Ω → G → G → Bool)
    (fullBits : List Bool)
    (known later : Nat → List Bool)
    (actual next : Nat → Bool)
    (decomposition : ∀ stage, stage < 123 →
      fullBits = known stage ++ actual stage :: next stage :: later stage)
    (base publicPoint : G) (secret : Nat) (lastBit : Bool)
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1
      (expectedBits actual 123 0) + (if lastBit then 1 else 0))
    (samplerEventEq : ∀ ω, samplerFailed ω = true ↔
      ω ∈ samplerExhaustion draws)
    (traceAtEmpty : ∀ ω (stage : Fin 123),
      samplerFailed ω = false →
      scan (stageTarget fault known ω stage.val)
        (stageObserve fault fullBits ω stage.val)
        (points ω stage.val) = none →
      ValidPath (choiceCount (sourceTrials (frames stage)))
        (Cryptopals.Fault66AbstractTrialTree.continues
          (sourceTrials (frames stage)))
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
        [] (trace ω stage) ∧
      ω ∈ reached stage (trace ω stage)) :
    P.real {ω | modeledHostResult samplerFailed points
      (stageTarget fault known) (stageObserve fault fullBits)
      base publicPoint ω ≠ some secret} ≤ (1 : ℝ) / 2 ^ 128 := by
  exact modeled_host_failure_at_most_target P frames reached choiceLaw
    draws drawLaw samplerFailed points (stageTarget fault known)
    (stageObserve fault fullBits) trace actual base publicPoint secret lastBit
    nonzero given encoded
    (source_observation_is_sound fault fullBits known later actual next
      decomposition)
    samplerEventEq traceAtEmpty

end Cryptopals.Fault66ConcreteObservationLaw
