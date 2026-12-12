import Fault66FullCellAdmittedBridge
import Fault66FullObservedStateMass
import FiniteFilteredCellUnconditionalMass

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The selected good cells from the earlier admitted-source proof also
occupy at least 1/4097 of the *full* reached source. Every nonempty full
cell has an admitted witness, so the existing checked good-child event can
be reused without a second source-frame comparison. -/
namespace Cryptopals.Fault66FullCellExistingGoodMass

open MeasureTheory ProbabilityTheory
open Cryptopals.FiniteDisjointCellMixture
open Cryptopals.Fault66FullCellAdmittedBridge
open Cryptopals.Fault66FullReachedCellMass
open Cryptopals.Fault66FullObservedStateMass
open Cryptopals.Fault66ActualObservedIndexFactor
open Cryptopals.Fault66ActualObservedPriorTranscript
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66ActualReachedMixture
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

theorem selected_old_good_subset_full_cell
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length) :
    selectedGoodCell templates full stage history within index ⊆
      fullPriorCell templates full stage history index := by
  intro source inGood
  have inAdmitted := selected_good_cell_subset templates full
    templateKnown templateFull stage history within index inGood
  have inPrior := ((mem_admitted_prior_cell templates full stage history
    within index source).mp inAdmitted).1
  exact (mem_full_prior_cell templates full stage history index source).mpr
    inPrior

theorem full_cell_old_selected_good_card_bound
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length) :
    (fullPriorCell templates full stage history index).card ≤
      4097 * (selectedGoodCell templates full stage history
        within index).card := by
  classical
  by_cases fullWitness : ∃ witness,
      witness ∈ fullPriorCell templates full stage history index
  · obtain ⟨accepted, acceptedIn⟩ := full_cell_has_admitted_witness
      templates full templateKnown templateFull stage history within
      index (Classical.choose fullWitness) (Classical.choose_spec fullWitness)
    have admittedWitness : ∃ witness,
        witness ∈ admittedPriorCell templates full stage history
          within index := ⟨accepted, acceptedIn⟩
    let selected := Classical.choose admittedWitness
    have selectedIn := Classical.choose_spec admittedWitness
    have selectedPrior := ((mem_admitted_prior_cell templates full
      stage history within index selected).mp selectedIn).1
    have count := good_for_witness_full_cell_bound templates full
      templateKnown templateFull stage history within index selected
      selectedPrior
    simpa only [selectedGoodCell, admittedWitness, dite_true,
      selected] using count
  · have empty : fullPriorCell templates full stage history index = ∅ := by
      ext source
      simpa using (show source ∉ fullPriorCell templates full
        stage history index from
          fun membership => fullWitness ⟨source, membership⟩)
    rw [empty]
    simp

theorem full_reached_old_good_filtered_mass
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    (select : PriorState stage history.length → Prop)
    [DecidablePred select] :
    (uniformOn (Set.univ : Set Source)).real
        (↑(unionCells (fun index => if select index then
          fullPriorCell templates full stage history index else ∅)) :
          Set Source) / 4097 ≤
      (uniformOn (Set.univ : Set Source)).real
        (↑(unionCells (fun index => if select index then
          selectedGoodCell templates full stage history within index
          else ∅)) : Set Source) := by
  exact Cryptopals.FiniteFilteredCellUnconditionalMass.filtered_cell_uniform_lower_mass
    (fullPriorCell templates full stage history)
    (selectedGoodCell templates full stage history within)
    (full_prior_cells_disjoint templates full stage history)
    (selected_old_good_subset_full_cell templates full templateKnown
      templateFull stage history within)
    (full_cell_old_selected_good_card_bound templates full templateKnown
      templateFull stage history within)
    select

theorem observed_full_reached_old_good_mass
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
            selectedGoodCell templates full stage history within index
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
  exact full_reached_old_good_filtered_mass templates full templateKnown
    templateFull stage history within
    (fun index => actualObservedOnIndex templates full stage history index =
      state)

end Cryptopals.Fault66FullCellExistingGoodMass
