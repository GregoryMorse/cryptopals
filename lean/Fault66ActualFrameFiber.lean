import Fault66ActualPriorIndexFiberIff
import Fault66GlobalPriorFrames

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The actual prior index fixes the current source frame even when two
worlds independently regenerate their completed histories and installed
global-prior fields. This is a deterministic bridge toward the selected
good-pair/successful-child inclusion. -/
namespace Cryptopals.Fault66ActualFrameFiber

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66GlobalPriorPairs
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualPriorIndexFiberIff
open Cryptopals.Fault66ActualEarlierCompletedFiber
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem global_frame_eq_of_prior_eq
    (templates : Fin 123 → List Nat → SourceFrame)
    (firstKeys secondKeys : Fin 123 → List Nat →
      Fin (Cryptopals.ConcreteCurve.challenge60Order - 1))
    (firstCompleted secondCompleted : Fin 123 → List Nat)
    (firstBound : ∀ previous,
      (firstCompleted previous).length ≤ attempts)
    (secondBound : ∀ previous,
      (secondCompleted previous).length ≤ attempts)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts)
    (samePrior :
      globalPrior templates firstKeys firstCompleted stage history =
        globalPrior templates secondKeys secondCompleted stage history) :
    globalFrames templates firstKeys firstCompleted firstBound
        stage history =
      globalFrames templates secondKeys secondCompleted secondBound
        stage history := by
  simp [globalFrames, bounded, withGlobalPrior, samePrior]

theorem actual_global_frame_eq_of_prior_index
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
    (sameIndex : actualPriorIndex templates full stage history
      firstRaw firstWorld =
        actualPriorIndex templates full stage history
          secondRaw secondWorld) :
    let firstCompleted := completedHistory templates
      (fun sourceSlot (_ : Unit) => firstRaw sourceSlot)
      (fun _ => firstWorld) full ()
    let secondCompleted := completedHistory templates
      (fun sourceSlot (_ : Unit) => secondRaw sourceSlot)
      (fun _ => secondWorld) full ()
    let firstBound : ∀ previous,
      (firstCompleted previous).length ≤ attempts :=
      completed_history_bound templates
        (fun sourceSlot (_ : Unit) => firstRaw sourceSlot)
        (fun _ => firstWorld) full ()
    let secondBound : ∀ previous,
      (secondCompleted previous).length ≤ attempts :=
      completed_history_bound templates
        (fun sourceSlot (_ : Unit) => secondRaw sourceSlot)
        (fun _ => secondWorld) full ()
    globalFrames templates (sourceKeys firstRaw) firstCompleted
        firstBound stage history =
      globalFrames templates (sourceKeys secondRaw) secondCompleted
        secondBound stage history := by
  intro firstCompleted secondCompleted firstBound secondBound
  obtain ⟨sameRaw, agree⟩ :=
    actual_prior_index_eq_implies_agreement templates full stage history
      firstRaw secondRaw firstWorld secondWorld sameIndex
  have sameEarlier : ∀ previous : Fin 123,
      previous.val < stage.val →
        firstCompleted previous = secondCompleted previous := by
    exact actual_earlier_completed_eq_of_reached_prior
      templates firstRaw secondRaw firstWorld secondWorld full
      templateKnown templateFull stage history.length
      (Nat.le_of_lt within) history (Nat.le_refl _) sameRaw agree
  have sameQueries :
      priorQuerySet templates stage history.length firstCompleted history
        (priorRawView stage history.length firstRaw) =
      priorQuerySet templates stage history.length secondCompleted history
        (priorRawView stage history.length secondRaw) := by
    rw [← sameRaw]
    exact prior_query_set_eq_of_earlier_completed
      templates stage history.length firstCompleted secondCompleted
      history (priorRawView stage history.length firstRaw) sameEarlier
  have samePrior :
      globalPrior templates (sourceKeys firstRaw) firstCompleted
        stage history =
      globalPrior templates (sourceKeys secondRaw) secondCompleted
        stage history := by
    calc
      _ = priorQuerySet templates stage history.length firstCompleted
          history (priorRawView stage history.length firstRaw) :=
        global_prior_factors_through_prior_raw_view
          templates firstRaw stage history.length (Nat.le_of_lt within)
          firstCompleted firstBound history (Nat.le_refl _)
      _ = priorQuerySet templates stage history.length secondCompleted
          history (priorRawView stage history.length secondRaw) :=
        sameQueries
      _ = _ :=
        (global_prior_factors_through_prior_raw_view
          templates secondRaw stage history.length (Nat.le_of_lt within)
          secondCompleted secondBound history (Nat.le_refl _)).symm
  exact global_frame_eq_of_prior_eq templates
    (sourceKeys firstRaw) (sourceKeys secondRaw)
    firstCompleted secondCompleted firstBound secondBound
    stage history (Nat.le_of_lt within) samePrior

end Cryptopals.Fault66ActualFrameFiber
