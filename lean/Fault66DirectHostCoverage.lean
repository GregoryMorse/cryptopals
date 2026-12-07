import Fault66DirectConsumedPath
import Fault66DirectStageEvent
import Fault66FixedBitsSourceTotal

set_option autoImplicit false
set_option Elab.async false

/-! Deterministic failure coverage for the direct indexed source tree.
Only a failed consumed stage needs a complete recorded realization.
Distributional laws for OS raw words and SHA outputs are separate. -/
namespace Cryptopals.Fault66DirectHostCoverage

open Cryptopals.FaultOracle
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectConsumedPath
open Cryptopals.Fault66DirectStageEvent
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ConcreteObservationLaw
open Cryptopals.Fault66PostLeadingBits
open Cryptopals.Fault66FixedBitsSourceTotal
open Cryptopals.Fault66BoundedStageControl

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem modeled_host_failure_covered
    {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (reached : Fin 123 → List Nat → Set Ω)
    (samplerEvent : Set Ω) (samplerFailed : Ω → Bool)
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
    (samplerEventEq : ∀ ω, samplerFailed ω = true ↔ ω ∈ samplerEvent)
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
    {ω | modeledHostResult samplerFailed points
      (stageTarget fault (fun index => fullBits.take index))
      (stageObserve fault fullBits) base publicPoint ω ≠ some secret} ⊆
      (⋃ stage : Fin 123, stageFailure (frames stage) (reached stage)) ∪
        samplerEvent := by
  intro ω bad
  by_cases failed : samplerFailed ω = true
  · exact Or.inr ((samplerEventEq ω).mp failed)
  · have clear : samplerFailed ω = false := by
      cases h : samplerFailed ω <;> simp_all
    have badScan : recoverScalar (points ω)
        (stageTarget fault (fun index => fullBits.take index) ω)
        (stageObserve fault fullBits ω)
        base publicPoint ≠ some secret := by
      simpa [modeledHostResult, clear] using bad
    obtain ⟨stage, upper, empty⟩ :=
      wrong_or_missing_requires_empty_stage (points ω)
        (stageTarget fault (fun index => fullBits.take index) ω)
        (stageObserve fault fullBits ω)
        (bitAt fullBits) base publicPoint secret (bitAt fullBits 123)
        (fixed_bits_observation_is_sound fault fullBits length ω)
        nonzero given encoded badScan
    let bounded : Fin 123 := ⟨stage, upper⟩
    have empty' : scan
        (fun point => classify (fault ω) point (fullBits.take stage))
        (fun point => oracle (fault ω) point point fullBits)
        (points ω stage) = none := by
      have targetEq :
          stageTarget fault (fun index => fullBits.take index) ω stage =
            (fun point => classify (fault ω) point (fullBits.take stage)) := by
        funext point
        simp [stageTarget, upper]
      have observeEq : stageObserve fault fullBits ω stage =
          (fun point => oracle (fault ω) point point fullBits) := by
        funext point
        simp [stageObserve, upper]
      simpa only [targetEq, observeEq] using empty
    have knownEq : ∀ history,
        (frames bounded history).known = fullBits.take stage :=
      frameKnown bounded
    have fullEq : ∀ history,
        Cryptopals.Fault66SourceTrialBridge.fullBits
          (frames bounded history) = fullBits := by
      intro history
      exact (frameBits bounded history).symm
    have valid := empty_scan_is_direct_valid_path
      (frames bounded) (pointOf ω bounded) (points ω stage)
      (fault ω) (fullBits.take stage) fullBits (trace ω bounded)
      knownEq fullEq
      (realizedAtEmpty ω bounded clear empty)
      (pointsEqAtEmpty ω bounded clear empty) empty'
    have inStage : ω ∈ stageFailure (frames bounded) (reached bounded) := by
      exact valid_path_reaches_failure
        (choices (frames bounded)) (keep (frames bounded))
        (reached bounded) ω attempts [] (trace ω bounded)
        valid (terminal ω bounded clear)
    exact Or.inl (Set.mem_iUnion.mpr ⟨bounded, inStage⟩)

end Cryptopals.Fault66DirectHostCoverage
