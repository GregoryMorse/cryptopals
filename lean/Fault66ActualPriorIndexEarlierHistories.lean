import Fault66ActualPriorStateIndex
import Fault66ActualEarlierCompletedFiber

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Equality of the actual finite raw/output prior index fixes each
completed stage before the current one. This is the deterministic factor
needed to derive a prior transcript observation from that index. -/
namespace Cryptopals.Fault66ActualPriorIndexEarlierHistories

open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualEarlierCompletedFiber
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem actual_prior_index_fixes_earlier_completed
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (same : actualPriorIndex templates full stage history
      firstRaw firstWorld =
      actualPriorIndex templates full stage history
        secondRaw secondWorld) :
    ∀ earlier : Fin 123, earlier.val < stage.val →
      completedHistory templates
          (fun slot (_ : Unit) => firstRaw slot)
          (fun _ => firstWorld) full () earlier =
        completedHistory templates
          (fun slot (_ : Unit) => secondRaw slot)
          (fun _ => secondWorld) full () earlier := by
  obtain ⟨sameRaw, agree⟩ :=
    actual_prior_index_eq_implies_agreement templates full stage history
      firstRaw secondRaw firstWorld secondWorld same
  exact actual_earlier_completed_eq_of_reached_prior templates
    firstRaw secondRaw firstWorld secondWorld full
    templateKnown templateFull stage history.length
    (Nat.le_of_lt within) history (Nat.le_refl _)
    sameRaw agree

end Cryptopals.Fault66ActualPriorIndexEarlierHistories
