import Fault66ObservedFrameEquality
import Fault66ActualGoodPairChild

set_option autoImplicit false
set_option Elab.async false

/-! Choose a frame once for each observed prior transcript and current
history. On a reached source world, this choice equals its actual frame;
the arbitrary empty-state branch is never used by a reached world. -/
namespace Cryptopals.Fault66ObservedStateFrame

open Cryptopals.Fault66ObservedFrameEquality
open Cryptopals.Fault66ActualObservedPriorTranscript
open Cryptopals.Fault66ActualGoodPairChild
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev Source := RawSource × World
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

noncomputable def observedFrame
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (state : PriorTraceState stage) (history : List Nat) :
    SourceFrame := by
  classical
  exact if witness : ∃ source : Source,
      actualReachedEvent templates full stage history
        source.1 source.2 ∧
      actualObservedPrior templates full stage source.1 source.2 =
        state then
    let source := Classical.choose witness
    (actualFrames templates full source.1 source.2) stage history
  else templates stage history

theorem observed_frame_eq_actual_on_reached
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (state : PriorTraceState stage) (history : List Nat)
    (within : history.length < attempts)
    (source : Source)
    (reached : actualReachedEvent templates full stage history
      source.1 source.2)
    (same : actualObservedPrior templates full stage
      source.1 source.2 = state) :
    observedFrame templates full stage state history =
      (actualFrames templates full source.1 source.2) stage history := by
  classical
  unfold observedFrame
  split_ifs with hWitness
  · let witness := Classical.choose hWitness
    have spec := Classical.choose_spec hWitness
    have sameObserved : actualObservedPrior templates full stage
        witness.1 witness.2 =
      actualObservedPrior templates full stage source.1 source.2 :=
      spec.2.trans same.symm
    have frameEq := observed_reached_fixes_global_frame
      templates full stage history within witness.1 source.1
      witness.2 source.2 sameObserved spec.1 reached
    exact frameEq
  · exact False.elim (hWitness ⟨source, reached, same⟩)

end Cryptopals.Fault66ObservedStateFrame
