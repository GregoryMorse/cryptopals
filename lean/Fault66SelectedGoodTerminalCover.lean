import Fault66FullCellExistingGoodMass
import Fault66ObservedStateFrame
import Fault66IndexedReachedChildPartition
import FiniteGoodOrTerminalMass

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The selected good event is charged either to an actual visited
successful child or to a parent that has already terminated. -/
namespace Cryptopals.Fault66SelectedGoodTerminalCover

open Cryptopals.FiniteDisjointCellMixture
open Cryptopals.Fault66FullCellExistingGoodMass
open Cryptopals.Fault66ObservedStateFrame
open Cryptopals.Fault66IndexedReachedChildPartition
open Cryptopals.Fault66ActualGoodPairChild
open Cryptopals.Fault66SelectedGoodReached
open Cryptopals.Fault66ActualObservedIndexFactor
open Cryptopals.Fault66ActualObservedPriorTranscript
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ActualPriorCellPartition
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66FullObservedStateMass
open Cryptopals.Fault66ActualReachedTracePrefix
open Cryptopals.Fault66IndexedHostPremises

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

noncomputable local instance (stage : Fin 123) (count : Nat) :
    Fintype (PriorState stage count) := Fintype.ofFinite _

noncomputable def selectedGoodObserved
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) (within : history.length < attempts)
    (state : PriorTraceState stage) : Finset Source := by
  classical
  exact unionCells (fun index : PriorState stage history.length =>
    if actualObservedOnIndex templates full stage history index =
        state then
      selectedGoodCell templates full stage history within index
    else ∅)

theorem selected_good_observed_reached_state
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (state : PriorTraceState stage) (source : Source)
    (member : source ∈ selectedGoodObserved templates full stage
      history within state) :
    actualReachedEvent templates full stage history
        source.1 source.2 ∧
      actualObservedPrior templates full stage source.1 source.2 =
        state := by
  classical
  obtain ⟨index, inCell⟩ :=
    (mem_union_cells _ source).mp member
  have selected : actualObservedOnIndex templates full stage
      history index = state := by
    by_contra notSelected
    simp [notSelected] at inCell
  have goodCell : source ∈ selectedGoodCell templates full stage
      history within index := by
    simpa only [selected, ↓reduceIte] using inCell
  have reached := selected_good_cell_reached templates full
    templateKnown templateFull stage history within index source
    goodCell
  have admitted := selected_good_cell_subset templates full
    templateKnown templateFull stage history within index goodCell
  have indexEq := ((mem_admitted_prior_cell templates full stage
    history within index source).mp admitted).1.1
  have factor := actual_observed_factors_through_prior_index
    templates full templateKnown templateFull stage history within
    source.1 source.2
  rw [indexEq] at factor
  exact ⟨reached, factor.symm.trans selected⟩

theorem selected_good_observed_member_union
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) (within : history.length < attempts)
    (state : PriorTraceState stage) (source : Source)
    (member : source ∈ selectedGoodObserved templates full stage
      history within state) :
    source ∈ unionCells
      (selectedGoodCell templates full stage history within) := by
  classical
  obtain ⟨index, inCell⟩ :=
    (mem_union_cells _ source).mp member
  have selected : actualObservedOnIndex templates full stage
      history index = state := by
    by_contra notSelected
    simp [notSelected] at inCell
  have goodCell : source ∈ selectedGoodCell templates full stage
      history within index := by
    simpa only [selected, ↓reduceIte] using inCell
  exact (mem_union_cells _ source).mpr ⟨index, goodCell⟩

theorem selected_good_terminal_or_visited_child
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (state : PriorTraceState stage) :
    (↑(selectedGoodObserved templates full stage history within state) :
      Set Source) ⊆
      ((↑(actualObservedFullReached templates full stage history state) :
        Set Source) \
          ⋃ choice : Fin (choices
            (observedFrame templates full stage state) history),
            actualReachedChildSet templates full stage history
              choice.val ∩
              {source : Source | actualObservedPrior templates full
                stage source.1 source.2 = state}) ∪
        (⋃ choice : Fin (choices
          (observedFrame templates full stage state) history),
          if keep (observedFrame templates full stage state)
              history choice.val then ∅ else
            actualReachedChildSet templates full stage history
              choice.val ∩
              {source : Source | actualObservedPrior templates full
                stage source.1 source.2 = state}) := by
  classical
  intro source member
  have ⟨reached, observed⟩ := selected_good_observed_reached_state
    templates full templateKnown templateFull stage history within
    state source member
  have inParent : source ∈ actualObservedFullReached templates full
      stage history state := by
    simp only [actualObservedFullReached, Finset.mem_filter,
      Finset.mem_univ, true_and]
    exact ⟨reached, observed⟩
  let children : Fin (choices
      (observedFrame templates full stage state) history) →
      Set Source := fun choice =>
    actualReachedChildSet templates full stage history choice.val ∩
      {source : Source | actualObservedPrior templates full stage
        source.1 source.2 = state}
  by_cases visited : source ∈ ⋃ choice, children choice
  · right
    obtain ⟨choice, inChild⟩ := Set.mem_iUnion.mp visited
    have actualChild : actualReachedEvent templates full stage
        (history ++ [choice.val]) source.1 source.2 := inChild.1
    have goodUnion := selected_good_observed_member_union
      templates full stage history within state source member
    obtain ⟨goodChoice, goodStop, tailGood, goodTrace⟩ :=
      selected_good_union_child templates full templateKnown
        templateFull stage history within source goodUnion
    obtain ⟨tailChild, childTrace⟩ :=
      actual_reached_trace_prefix templates full stage
        (history ++ [choice.val]) source.1 source.2 actualChild
    have sameTail : goodChoice.val :: tailGood =
        choice.val :: tailChild := by
      have pathEq : history ++ goodChoice.val :: tailGood =
          history ++ choice.val :: tailChild := by
        simpa only [List.append_assoc, List.singleton_append] using
          goodTrace.symm.trans childTrace
      exact List.append_cancel_left pathEq
    have sameChoice : goodChoice.val = choice.val :=
      (List.cons.inj sameTail).1
    have frameEq := observed_frame_eq_actual_on_reached
      templates full stage state history within source reached observed
    have stopped : keep
        (observedFrame templates full stage state)
        history choice.val = false := by
      rw [← sameChoice]
      unfold keep choices
      rw [frameEq]
      exact goodStop
    apply Set.mem_iUnion.mpr
    refine ⟨choice, ?_⟩
    simpa [children, stopped] using inChild
  · left
    exact ⟨inParent, visited⟩

end Cryptopals.Fault66SelectedGoodTerminalCover
