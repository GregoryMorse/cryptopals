import FiniteIndexedAdmittedEvent
import Fault66ActualReachedMixture

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Identify the finite mixture's admitted-cell union with the actual
indexed reached-and-admitted source event. The generic index theorem is
proved separately to keep the large source predicates opaque here. -/
namespace Cryptopals.Fault66ActualReachedEventBridge

open Cryptopals.FiniteDisjointCellMixture
open Cryptopals.FiniteIndexedAdmittedEvent
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ActualPriorCellPartition
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66IndexedSourceCoordinates
open MeasureTheory ProbabilityTheory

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
noncomputable local instance (stage : Fin 123) (count : Nat) :
    Fintype (PriorState stage count) := Fintype.ofFinite _

private theorem admitted_prior_cell_eq_indexed_cell
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length) :
    admittedPriorCell templates full stage history within index =
      cell
        (fun source : Source => actualPriorIndex templates full stage
          history source.1 source.2)
        (reachedPriorEvent templates full stage history)
        (fun source : Source => source.1
          (currentSlot stage history.length within) ∈ successfulTables)
        index := by
  classical
  ext source
  simp only [admittedPriorCell, priorCell, cell, Finset.mem_filter,
    Finset.mem_univ, true_and, Set.mem_ofPred_eq, and_assoc]

theorem mem_union_admitted_prior_cells_iff
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (source : Source) :
    source ∈ unionCells
      (admittedPriorCell templates full stage history within) ↔
        actualReachedEvent templates full stage history
            source.1 source.2 ∧
          source.1 (currentSlot stage history.length within) ∈
            successfulTables := by
  classical
  have familyEq :
      admittedPriorCell templates full stage history within =
        cell
          (fun source : Source => actualPriorIndex templates full stage
            history source.1 source.2)
          (reachedPriorEvent templates full stage history)
          (fun source : Source => source.1
            (currentSlot stage history.length within) ∈ successfulTables) := by
    funext index
    exact admitted_prior_cell_eq_indexed_cell templates full stage
      history within index
  rw [familyEq]
  exact mem_union_cells_iff_reached_and_admitted
    (fun source : Source => actualPriorIndex templates full stage history
      source.1 source.2)
    (reachedPriorEvent templates full stage history)
    (fun source : Source => actualReachedEvent templates full stage history
      source.1 source.2)
    (fun source : Source => source.1
      (currentSlot stage history.length within) ∈ successfulTables)
    (fun source => actual_reached_event_factors_through_prior_index
      templates full templateKnown templateFull stage history
      (Nat.le_of_lt within) source.1 source.2)
    source

noncomputable def actualAdmittedReached
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts) : Finset Source := by
  classical
  exact Finset.univ.filter (fun source =>
    actualReachedEvent templates full stage history source.1 source.2 ∧
      source.1 (currentSlot stage history.length within) ∈
        successfulTables)

theorem union_admitted_prior_cells_eq_actual_reached
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts) :
    unionCells (admittedPriorCell templates full stage history within) =
      actualAdmittedReached templates full stage history within := by
  classical
  ext source
  rw [mem_union_admitted_prior_cells_iff templates full
    templateKnown templateFull stage history within source]
  simp only [actualAdmittedReached, Finset.mem_filter,
    Finset.mem_univ, true_and]

theorem actual_reached_good_mass
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    (positive : 0 <
      (actualAdmittedReached templates full stage history within).card) :
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑(actualAdmittedReached templates full stage history
        within) : Set Source)).real
        (↑(unionCells (selectedGoodCell templates full stage history
          within)) : Set Source) := by
  rw [← union_admitted_prior_cells_eq_actual_reached templates full
    templateKnown templateFull stage history within] at positive ⊢
  exact actual_admitted_reached_mixture_good_mass templates full
    templateKnown templateFull stage history within positive

end Cryptopals.Fault66ActualReachedEventBridge
