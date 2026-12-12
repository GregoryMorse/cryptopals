import Fault66ActualObservedPriorTranscript
import Fault66ObservedHistoryInjective

set_option autoImplicit false
set_option Elab.async false

/-! Equality of actual bounded prior observations determines every
completed earlier choice history, without comparing raw tables or worlds. -/
namespace Cryptopals.Fault66ObservedCompletedHistory

open Cryptopals.Fault66ActualObservedPriorTranscript
open Cryptopals.Fault66ObservedHistoryInjective
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable

theorem observed_fixes_earlier_completed
    (templates : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (same : actualObservedPrior templates full stage
      firstRaw firstWorld =
      actualObservedPrior templates full stage
        secondRaw secondWorld) :
    ∀ previous : Fin stage.val,
      completedHistory templates
          (fun slot (_ : Unit) => firstRaw slot)
          (fun _ => firstWorld) full () (priorStage stage previous) =
        completedHistory templates
          (fun slot (_ : Unit) => secondRaw slot)
          (fun _ => secondWorld) full () (priorStage stage previous) := by
  intro previous
  let firstDraws : Fin requests → Unit → RawTable :=
    fun slot _ => firstRaw slot
  let secondDraws : Fin requests → Unit → RawTable :=
    fun slot _ => secondRaw slot
  let firstWorlds : Unit → World := fun _ => firstWorld
  let secondWorlds : Unit → World := fun _ => secondWorld
  have sameAt := congrFun same previous
  change encodeHistory
      (completedHistory templates firstDraws firstWorlds full ()
        (priorStage stage previous))
      (completed_history_values_below_upper templates firstDraws
        firstWorlds full () (priorStage stage previous)) =
    encodeHistory
      (completedHistory templates secondDraws secondWorlds full ()
        (priorStage stage previous))
      (completed_history_values_below_upper templates secondDraws
        secondWorlds full () (priorStage stage previous)) at sameAt
  exact encode_history_injective_on_bounded
    (completedHistory templates firstDraws firstWorlds full ()
      (priorStage stage previous))
    (completedHistory templates secondDraws secondWorlds full ()
      (priorStage stage previous))
    (completed_history_bound templates firstDraws firstWorlds full ()
      (priorStage stage previous))
    (completed_history_bound templates secondDraws secondWorlds full ()
      (priorStage stage previous))
    (completed_history_values_below_upper templates firstDraws
      firstWorlds full () (priorStage stage previous))
    (completed_history_values_below_upper templates secondDraws
      secondWorlds full () (priorStage stage previous)) sameAt

end Cryptopals.Fault66ObservedCompletedHistory
