import Fault66WitnessGoodCoordinates
import Fault66ActualFrameFiber

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A selected pair counted in a witnessed prior cell is good under the
actual source's current frame. The witness and source frames are equal on
that cell, but their future raw tables and unqueried outputs remain free. -/
namespace Cryptopals.Fault66SelectedGoodActualPair

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66WitnessGoodCoordinates
open Cryptopals.Fault66ActualFrameFiber
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ActualSourceCoordinates
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66ReachedCellGoodMass
open Cryptopals.Fault66IdealOutcomeCount

attribute [local irreducible]
  Cryptopals.Fault66ActualSourceCoordinates.sourceReordered
  Cryptopals.Fault66CurvePriorStateMixture.liftedFreshGood

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev Source := RawSource × World
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem good_for_witness_is_actual_good_pair
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (witness source : Source)
    (sameIndex : actualPriorIndex templates full stage history
      witness.1 witness.2 =
        actualPriorIndex templates full stage history
          source.1 source.2)
    (member : source ∈ goodForWitness templates full stage history
      within witness) :
    let completedWitness := completedHistory templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
    let completedSource := completedHistory templates
      (fun sourceSlot (_ : Unit) => source.1 sourceSlot)
      (fun _ => source.2) full ()
    let sourceBound : ∀ previous,
      (completedSource previous).length ≤ attempts :=
      completed_history_bound templates
        (fun sourceSlot (_ : Unit) => source.1 sourceSlot)
        (fun _ => source.2) full ()
    let frameSource := globalFrames templates
      (sourceKeys source.1) completedSource sourceBound stage history
    let old := (sourceReordered stage history.length within witness).1.1
    let inputs := priorQuerySet templates stage history.length
      completedWitness history old
    (source.1 (currentSlot stage history.length within), source.2) ∈
      liftedFreshGood frameSource (fiberEvent inputs witness.2) := by
  intro completedWitness completedSource sourceBound frameSource old inputs
  let witnessBound : ∀ previous,
      (completedWitness previous).length ≤ attempts :=
    completed_history_bound templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
  let frameWitness := globalFrames templates
    (sourceKeys witness.1) completedWitness witnessBound stage history
  have sameFrame : frameWitness = frameSource :=
    actual_global_frame_eq_of_prior_index templates full
      templateKnown templateFull stage history within
      witness.1 source.1 witness.2 source.2 sameIndex
  have pair :
      (sourceReordered stage history.length within source).2 ∈
        liftedFreshGood frameWitness (fiberEvent inputs witness.2) := by
    exact good_for_witness_pair templates full stage history within
      witness source member
  have actualPair :
      (source.1 (currentSlot stage history.length within), source.2) ∈
        liftedFreshGood frameWitness (fiberEvent inputs witness.2) := by
    have pairEq :
        (sourceReordered stage history.length within source).2 =
          (source.1 (currentSlot stage history.length within), source.2) := by
      apply Prod.ext
      · exact source_reordered_next stage history.length within source
      · exact source_reordered_world stage history.length within source
    exact pairEq ▸ pair
  rw [← sameFrame]
  exact actualPair

end Cryptopals.Fault66SelectedGoodActualPair
