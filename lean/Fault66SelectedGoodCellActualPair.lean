import Fault66SelectedGoodActualPair
import Fault66SelectedGoodCellWitness

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Every member of a selected good cell has a good current table/output
pair in its own actual frame, for the selected cell's witness output fiber. -/
namespace Cryptopals.Fault66SelectedGoodCellActualPair

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualSourceCoordinates
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66ReachedCellGoodMass
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66SelectedGoodActualPair
open Cryptopals.Fault66SelectedGoodCellWitness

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
private abbrev PriorState (stage : Fin 123) (count : Nat) :=
  (PriorSlot stage count → RawTable) ×
    ((Point × Point) → Option Sample)

theorem selected_good_cell_actual_pair
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length) (source : Source)
    (member : source ∈ selectedGoodCell templates full stage history
      within index) :
    ∃ witness : Source,
      witness ∈ admittedPriorCell templates full stage history within index ∧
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
  obtain ⟨witness, witnessIn, sameIndex, memberGood⟩ :=
    selected_good_cell_witness templates full templateKnown templateFull
      stage history within index source member
  exact ⟨witness, witnessIn,
    good_for_witness_is_actual_good_pair templates full templateKnown
      templateFull stage history within witness source sameIndex memberGood⟩

end Cryptopals.Fault66SelectedGoodCellActualPair
