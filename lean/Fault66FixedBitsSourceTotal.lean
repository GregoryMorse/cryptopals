import Fault66ConcreteObservationLaw
import Fault66PostLeadingBits

set_option autoImplicit false
set_option Elab.async false

/-! Specialize the conditional 125-bit source event theorem to one fixed
124-bit post-leading-one victim list. Every recoverable stage takes its
prefix and two next bits from that same list. -/
namespace Cryptopals.Fault66FixedBitsSourceTotal

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66PostLeadingBits
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66AbstractTrialTree
open Cryptopals.Fault66SourceEventTotal

private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (1 * (2 * 2 ^ 124))

theorem fixed_bits_observation_is_sound
    {Ω : Type*} {G : Type} [AddCommGroup G]
    (fault : Ω → G → G → Bool)
    (fullBits : List Bool) (length : fullBits.length = 124) :
    ∀ ω stage point aimed,
      stageTarget fault (fun index => fullBits.take index)
        ω stage point = some aimed →
      stageObserve fault fullBits ω stage point = true →
      bitAt fullBits stage = !aimed := by
  exact source_observation_is_sound fault fullBits
    (fun index => fullBits.take index)
    (fun index => fullBits.drop (index + 2))
    (bitAt fullBits)
    (fun index => bitAt fullBits (index + 1))
    (full_width_stage_decomposition fullBits length)

theorem fixed_bits_host_failure_at_most_target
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
    (fullBits : List Bool) (length : fullBits.length = 124)
    (base publicPoint : G) (secret : Nat)
    (nonzero : base ≠ 0)
    (given : publicPoint = secret • base)
    (encoded : secret = 2 * coefficient 1
      (expectedBits (bitAt fullBits) 123 0) +
        (if bitAt fullBits 123 then 1 else 0))
    (samplerEventEq : ∀ ω, samplerFailed ω = true ↔
      ω ∈ samplerExhaustion draws)
    (traceAtEmpty : ∀ ω (stage : Fin 123),
      samplerFailed ω = false →
      scan (stageTarget fault (fun index => fullBits.take index)
          ω stage.val)
        (stageObserve fault fullBits ω stage.val)
        (points ω stage.val) = none →
      ValidPath (choiceCount (sourceTrials (frames stage)))
        (Cryptopals.Fault66AbstractTrialTree.continues
          (sourceTrials (frames stage)))
        Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
        [] (trace ω stage) ∧
      ω ∈ reached stage (trace ω stage)) :
    P.real {ω | modeledHostResult samplerFailed points
      (stageTarget fault (fun index => fullBits.take index))
      (stageObserve fault fullBits)
      base publicPoint ω ≠ some secret} ≤ (1 : ℝ) / 2 ^ 128 := by
  exact source_host_failure_at_most_target P frames reached choiceLaw
    draws drawLaw samplerFailed points trace fault fullBits
    (fun index => fullBits.take index)
    (fun index => fullBits.drop (index + 2))
    (bitAt fullBits)
    (fun index => bitAt fullBits (index + 1))
    (full_width_stage_decomposition fullBits length)
    base publicPoint secret (bitAt fullBits 123)
    nonzero given encoded samplerEventEq traceAtEmpty

end Cryptopals.Fault66FixedBitsSourceTotal
