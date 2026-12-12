import Fault66FullReachedCellMass

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Replacing only the current raw table preserves the actual reached
prior cell. The prior index, raw tail and shared output function stay fixed. -/
namespace Cryptopals.Fault66FullCellCurrentReplacement

open Cryptopals.Fault66FullReachedCellMass
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ActualSourceCoordinates
open Cryptopals.Fault66ActualPriorCellPartition
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.Fault66IndexedPriorQuerySet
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
private abbrev PriorState (stage : Fin 123) (count : Nat) :=
  (PriorSlot stage count → RawTable) ×
    ((Point × Point) → Option Sample)

noncomputable local instance : Fintype Source := Fintype.ofFinite _

theorem full_cell_replace_current
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length)
    (table : RawTable)
    (witness : Source)
    (witnessIn : witness ∈ fullPriorCell templates full stage history index) :
    ∃ accepted : Source,
      accepted ∈ priorCell templates full stage history index ∧
        accepted.1 (currentSlot stage history.length within) = table := by
  classical
  let split := sourceReordered stage history.length within
  let coords := split witness
  let newCoords := ((coords.1.1, coords.1.2), (table, coords.2.2))
  let accepted := split.symm newCoords
  have splitAccepted : split accepted = newCoords :=
    split.apply_symm_apply newCoords
  have inCell := (mem_full_prior_cell templates full stage history
    index witness).mp witnessIn
  have oldEq : (split accepted).1.1 = (split witness).1.1 := by
    rw [splitAccepted]
  have worldEq : ∀ input ∈
      Cryptopals.Fault66IndexedPriorQuerySet.priorQuerySet templates
        stage history.length
        (Cryptopals.Fault66ActualCompletedHistory.completedHistory
          templates (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
          (fun _ => witness.2) full ()) history
        (split witness).1.1,
      (split accepted).2.2 input = (split witness).2.2 input := by
    intro input _
    rw [splitAccepted]
  have acceptedPrior : accepted ∈ priorCell templates full stage history
      index := by
    have factor := reached_cell_iff_reordered_old_coordinates
      templates full templateKnown templateFull stage history within
      index witness accepted inCell.1 inCell.2
    dsimp only at factor
    exact factor.mpr ⟨oldEq, worldEq⟩
  have acceptedTable : accepted.1
      (currentSlot stage history.length within) = table := by
    have coordTable : (split accepted).2.1 = table := by
      rw [splitAccepted]
    rw [← source_reordered_next stage history.length within accepted]
    exact coordTable
  exact ⟨accepted, acceptedPrior, acceptedTable⟩

end Cryptopals.Fault66FullCellCurrentReplacement
