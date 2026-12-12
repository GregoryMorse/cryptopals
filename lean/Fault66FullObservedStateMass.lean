import Fault66FullReachedCellMass
import Fault66ActualObservedIndexFactor

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The full reached-source mass bound filtered by the actual observed
earlier-stage transcript, with no current-table admission condition. -/
namespace Cryptopals.Fault66FullObservedStateMass

open MeasureTheory ProbabilityTheory
open Cryptopals.FiniteDisjointCellMixture
open Cryptopals.Fault66FullReachedCellMass
open Cryptopals.Fault66ActualObservedIndexFactor
open Cryptopals.Fault66ActualObservedPriorTranscript
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualPriorCellPartition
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

theorem mem_filtered_full_iff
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
          fullPriorCell templates full stage history index
        else ∅) ↔
      actualReachedEvent templates full stage history source.1 source.2 ∧
        select (actualPriorIndex templates full stage history
          source.1 source.2) := by
  classical
  constructor
  · intro filtered
    obtain ⟨index, inFiltered⟩ := (mem_union_cells _ source).mp filtered
    have selected : select index := by
      by_contra notSelected
      simp [notSelected] at inFiltered
    have inCell : source ∈ fullPriorCell templates full stage history
        index := by
      simpa only [selected, ↓reduceIte] using inFiltered
    have inBase : source ∈ unionCells
        (fullPriorCell templates full stage history) :=
      (mem_union_cells _ source).mpr ⟨index, inCell⟩
    have same := ((mem_full_prior_cell templates full stage history
      index source).mp inCell).1
    constructor
    · have reached := (Set.ext_iff.mp
        (full_reached_union_eq_actual_reached templates full
          templateKnown templateFull stage history
          (Nat.le_of_lt within)) source).mp inBase
      exact reached
    · exact same ▸ selected
  · rintro ⟨inActual, selected⟩
    have inBase : source ∈ unionCells
        (fullPriorCell templates full stage history) := by
      apply (Set.ext_iff.mp
        (full_reached_union_eq_actual_reached templates full
          templateKnown templateFull stage history
          (Nat.le_of_lt within)) source).mpr
      exact inActual
    obtain ⟨index, inCell⟩ := (mem_union_cells _ source).mp inBase
    have same := ((mem_full_prior_cell templates full stage history
      index source).mp inCell).1
    apply (mem_union_cells _ source).mpr
    refine ⟨index, ?_⟩
    have selectedIndex : select index := same ▸ selected
    simpa only [selectedIndex, ↓reduceIte] using inCell

noncomputable def actualObservedFullReached
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (state : PriorTraceState stage) : Finset Source := by
  classical
  exact Finset.univ.filter (fun source =>
    actualReachedEvent templates full stage history source.1 source.2 ∧
      actualObservedPrior templates full stage source.1 source.2 = state)

theorem mem_actual_observed_full_reached_iff
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (state : PriorTraceState stage) (source : Source) :
    source ∈ actualObservedFullReached templates full stage history state ↔
      source ∈ unionCells (fun index =>
        if actualObservedOnIndex templates full stage history index =
            state then
          fullPriorCell templates full stage history index else ∅) := by
  classical
  have factor := actual_observed_factors_through_prior_index
    templates full templateKnown templateFull stage history within
    source.1 source.2
  rw [mem_filtered_full_iff templates full templateKnown templateFull
    stage history within
    (fun index => actualObservedOnIndex templates full stage history
      index = state) source]
  simp only [actualObservedFullReached, Finset.mem_filter,
    Finset.mem_univ, true_and, factor]

theorem observed_full_reached_good_mass
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (state : PriorTraceState stage)
    [MeasurableSpace Source] [MeasurableSingletonClass Source] :
    (uniformOn (Set.univ : Set Source)).real
        (↑(actualObservedFullReached templates full stage history state) :
          Set Source) / 4097 ≤
      (uniformOn (Set.univ : Set Source)).real
        (↑(unionCells (fun index =>
          if actualObservedOnIndex templates full stage history index =
              state then
            selectedFullGoodCell templates full stage history within index
          else ∅)) : Set Source) := by
  classical
  have baseEq : actualObservedFullReached templates full stage history
      state = unionCells (fun index =>
        if actualObservedOnIndex templates full stage history index =
            state then
          fullPriorCell templates full stage history index else ∅) := by
    ext source
    exact mem_actual_observed_full_reached_iff templates full
      templateKnown templateFull stage history within state source
  rw [baseEq]
  exact full_reached_filtered_mass templates full templateKnown
    templateFull stage history within
    (fun index => actualObservedOnIndex templates full stage history index =
      state)

end Cryptopals.Fault66FullObservedStateMass
