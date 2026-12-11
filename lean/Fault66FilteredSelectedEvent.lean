import Fault66FilteredSelectedMass
import Fault66ActualReachedEventBridge

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A filtered admitted-cell union is exactly the actual reached/admitted
event restricted by its computed finite prior-state index. -/
namespace Cryptopals.Fault66FilteredSelectedEvent

open MeasureTheory ProbabilityTheory
open Cryptopals.FiniteDisjointCellMixture
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ActualReachedEventBridge
open Cryptopals.Fault66ActualPriorCellPartition
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66FilteredSelectedMass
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
noncomputable local instance (stage : Fin 123) (count : Nat) :
    Fintype (PriorState stage count) := Fintype.ofFinite _

noncomputable def selectedActualReached
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (select : PriorState stage history.length → Prop)
    [DecidablePred select] : Finset Source := by
  classical
  exact (actualAdmittedReached templates full stage history within).filter
    (fun source => select (actualPriorIndex templates full stage history
      source.1 source.2))

theorem mem_filtered_admitted_iff
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (select : PriorState stage history.length → Prop)
    [DecidablePred select] (source : Source) :
    source ∈ unionCells (fun index =>
        if select index then
          admittedPriorCell templates full stage history within index
        else ∅) ↔
      source ∈ actualAdmittedReached templates full stage history within ∧
        select (actualPriorIndex templates full stage history
          source.1 source.2) := by
  classical
  constructor
  · intro filtered
    obtain ⟨index, inFiltered⟩ := (mem_union_cells _ source).mp filtered
    have selected : select index := by
      by_contra notSelected
      simp [notSelected] at inFiltered
    have inCell : source ∈ admittedPriorCell templates full stage history
        within index := by
      simpa only [selected, ↓reduceIte] using inFiltered
    have inBase : source ∈ unionCells
        (admittedPriorCell templates full stage history within) :=
      (mem_union_cells _ source).mpr ⟨index, inCell⟩
    have same := ((mem_admitted_prior_cell templates full stage history
      within index source).mp inCell).1.1
    constructor
    · exact (union_admitted_prior_cells_eq_actual_reached templates full
        templateKnown templateFull stage history within) ▸ inBase
    · exact same ▸ selected
  · rintro ⟨inActual, selected⟩
    have inBase : source ∈ unionCells
        (admittedPriorCell templates full stage history within) := by
      rw [union_admitted_prior_cells_eq_actual_reached templates full
        templateKnown templateFull stage history within]
      exact inActual
    obtain ⟨index, inCell⟩ := (mem_union_cells _ source).mp inBase
    have same := ((mem_admitted_prior_cell templates full stage history
      within index source).mp inCell).1.1
    apply (mem_union_cells _ source).mpr
    refine ⟨index, ?_⟩
    have selectedIndex : select index := same ▸ selected
    simpa only [selectedIndex, ↓reduceIte] using inCell

theorem filtered_union_eq_selected_actual_reached
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (select : PriorState stage history.length → Prop)
    [DecidablePred select] :
    unionCells (fun index =>
      if select index then
        admittedPriorCell templates full stage history within index
      else ∅) =
      selectedActualReached templates full stage history within select := by
  classical
  ext source
  rw [mem_filtered_admitted_iff templates full templateKnown templateFull
    stage history within select source]
  simp only [selectedActualReached, Finset.mem_filter]

theorem selected_actual_reached_good_mass
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (select : PriorState stage history.length → Prop)
    [DecidablePred select]
    [MeasurableSpace Source] [MeasurableSingletonClass Source] :
    (uniformOn (Set.univ : Set Source)).real
        (↑(selectedActualReached templates full stage history within
          select) : Set Source) / 4097 ≤
      (uniformOn (Set.univ : Set Source)).real
        (↑(unionCells (fun index =>
          if select index then
            selectedGoodCell templates full stage history within index
          else ∅)) : Set Source) := by
  rw [← filtered_union_eq_selected_actual_reached templates full
    templateKnown templateFull stage history within select]
  exact filtered_selected_good_mass templates full templateKnown
    templateFull stage history within select

end Cryptopals.Fault66FilteredSelectedEvent
