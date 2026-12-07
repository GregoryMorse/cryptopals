import Fault66FixedBitsSourceTotal
import Fault66LazyCandidateScan

set_option autoImplicit false
set_option Elab.async false

/-! Transfer the conditional 125-bit result from complete ideal candidate
tapes to the Python/C# style on-demand scan. A successful observed prefix
ignores all unread candidates; a failed stage consumes its full budget. -/
namespace Cryptopals.Fault66LazySourceTotal

open MeasureTheory ProbabilityTheory
open Cryptopals.FaultOracle
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66PostLeadingBits
open Cryptopals.Fault66FixedBitsSourceTotal
open Cryptopals.Fault66LazyCandidateScan
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66AbstractTrialTree
open Cryptopals.Fault66SourceEventTotal

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawTable := Fin 256 → Fin (1 * (2 * 2 ^ 124))

theorem lazy_fixed_bits_failure_at_most_target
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
    (consumed unread : Ω → Nat → List G)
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
    (fullLength : ∀ ω, samplerFailed ω = false → ∀ stage,
      (consumed ω stage ++ unread ω stage).length = attempts)
    (completed : ∀ ω, samplerFailed ω = false → ∀ stage,
      (scan (stageTarget fault (fun index => fullBits.take index)
        ω stage)
        (stageObserve fault fullBits ω stage)
        (consumed ω stage)).isSome ∨
      (consumed ω stage).length = attempts)
    (traceAtEmpty : ∀ ω (stage : Fin 123),
      samplerFailed ω = false →
      scan (stageTarget fault (fun index => fullBits.take index)
          ω stage.val)
        (stageObserve fault fullBits ω stage.val)
        (consumed ω stage.val ++ unread ω stage.val) = none →
      ValidPath (choiceCount (sourceTrials (frames stage)))
        (Cryptopals.Fault66AbstractTrialTree.continues
          (sourceTrials (frames stage))) attempts [] (trace ω stage) ∧
      ω ∈ reached stage (trace ω stage)) :
    P.real {ω | modeledHostResult samplerFailed consumed
      (stageTarget fault (fun index => fullBits.take index))
      (stageObserve fault fullBits)
      base publicPoint ω ≠ some secret} ≤ (1 : ℝ) / 2 ^ 128 := by
  let eager : Ω → Nat → List G :=
    fun ω stage => consumed ω stage ++ unread ω stage
  have sameResult (ω : Ω) :
      modeledHostResult samplerFailed consumed
        (stageTarget fault (fun index => fullBits.take index))
        (stageObserve fault fullBits) base publicPoint ω =
      modeledHostResult samplerFailed eager
        (stageTarget fault (fun index => fullBits.take index))
        (stageObserve fault fullBits) base publicPoint ω := by
    by_cases stopped : samplerFailed ω = true
    · simp only [modeledHostResult, stopped, ↓reduceIte]
    · have available : samplerFailed ω = false := by
        cases h : samplerFailed ω with
        | false => rfl
        | true => exact False.elim (stopped h)
      simp only [modeledHostResult, available, Bool.false_eq_true,
        ↓reduceIte]
      exact recover_scalar_lazy_eager_agree (consumed ω) (unread ω)
        (stageTarget fault (fun index => fullBits.take index) ω)
        (stageObserve fault fullBits ω) base publicPoint attempts
        (fullLength ω available) (completed ω available)
  have eagerBound := fixed_bits_host_failure_at_most_target
    P frames reached choiceLaw draws drawLaw samplerFailed eager trace
    fault fullBits length base publicPoint secret nonzero given encoded
    samplerEventEq traceAtEmpty
  simpa only [eager, sameResult] using eagerBound

end Cryptopals.Fault66LazySourceTotal
