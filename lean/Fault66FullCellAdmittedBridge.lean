import Fault66FullReachedCellMass

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Each nonempty full reached prior cell contains an admitted source.
The proof uses the checked free-tail product count and therefore does not
expand a concrete 256-word table or alter the source distribution. -/
namespace Cryptopals.Fault66FullCellAdmittedBridge

open Cryptopals.Fault66FullReachedCellMass
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ReachedCellGoodMass
open Cryptopals.Fault66ActualSourceCoordinates
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66ActualPriorCellPartition
open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.FiniteFreeTailGoodMass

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
private abbrev Tail (stage : Fin 123) (count : Nat)
    (within : count < attempts) :=
  LaterSlot stage count within → RawTable

noncomputable local instance : Fintype Point := Fintype.ofFinite _
noncomputable local instance : Fintype Source := Fintype.ofFinite _

theorem full_cell_admitted_eq_pullback
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length)
    (witness : Source)
    (witnessIn : witness ∈ fullPriorCell templates full stage history index) :
    let completed := completedHistory templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
    let old := (sourceReordered stage history.length within witness).1.1
    let inputs := priorQuerySet templates stage history.length
      completed history old
    admittedPriorCell templates full stage history within index =
      pullbackCell (sourceReordered stage history.length within)
        (admittedCell (Tail := Tail stage history.length within)
          old successfulTables (reachedWorldFiber inputs witness.2)) := by
  classical
  intro completed old inputs
  have inCell := (mem_full_prior_cell templates full stage history
    index witness).mp witnessIn
  have setEq := actual_reached_admitted_set_eq_source_cell
    templates full templateKnown templateFull stage history within
    index witness inCell.1 inCell.2
  dsimp only at setEq
  ext source
  exact (mem_admitted_prior_cell templates full stage history within
    index source).trans (Set.ext_iff.mp setEq source)

theorem full_cell_has_admitted_witness
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length)
    (witness : Source)
    (witnessIn : witness ∈ fullPriorCell templates full stage history index) :
    ∃ accepted : Source,
      accepted ∈ admittedPriorCell templates full stage history
        within index := by
  classical
  let completed := completedHistory templates
    (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
    (fun _ => witness.2) full ()
  let old := (sourceReordered stage history.length within witness).1.1
  let inputs := priorQuerySet templates stage history.length
    completed history old
  have admittedEq := full_cell_admitted_eq_pullback templates full
    templateKnown templateFull stage history within index witness witnessIn
  dsimp only at admittedEq
  have tailPositive :
      0 < Fintype.card (Tail stage history.length within) := by
    apply Fintype.card_pos_iff.mpr
    exact ⟨fun _ => fun _ => 0⟩
  have worldsPositive :
      0 < (reachedWorldFiber inputs witness.2).card := by
    apply Finset.card_pos.mpr
    exact ⟨witness.2,
      (mem_reached_world_fiber inputs witness.2 witness.2).mpr
        (by intro input member; rfl)⟩
  have positive :
      0 < (admittedPriorCell templates full stage history within
        index).card := by
    rw [admittedEq, pullback_cell_card, admitted_cell_card]
    exact Nat.mul_pos tailPositive
      (Nat.mul_pos successful_tables_positive worldsPositive)
  exact Finset.card_pos.mp positive

end Cryptopals.Fault66FullCellAdmittedBridge
