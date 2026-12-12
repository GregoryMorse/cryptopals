import Fault66FullReachedFiberMass
import Fault66ActualReachedMixture
import FiniteFilteredCellUnconditionalMass

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Count selected good sources against a complete actual reached cell,
without conditioning on admission of its current 256-word raw table. -/
namespace Cryptopals.Fault66FullReachedCellMass

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66FullReachedFiberMass
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ReachedCellGoodMass
open Cryptopals.Fault66ActualSourceCoordinates
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualPriorCellPartition
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66FullWorldFiberLift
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
private abbrev PriorRaw (stage : Fin 123) (count : Nat) :=
  PriorSlot stage count → RawTable
private abbrev Tail (stage : Fin 123) (count : Nat)
    (within : count < attempts) :=
  LaterSlot stage count within → RawTable

noncomputable local instance : Fintype Point := Fintype.ofFinite _
noncomputable local instance : Fintype Source := Fintype.ofFinite _
noncomputable local instance (stage : Fin 123) (count : Nat) :
    Fintype (PriorState stage count) := Fintype.ofFinite _

noncomputable def fullPriorCell
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (index : PriorState stage history.length) : Finset Source := by
  classical
  exact Finset.univ.filter (fun source =>
    source ∈ priorCell templates full stage history index)

theorem mem_full_prior_cell
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (index : PriorState stage history.length)
    (source : Source) :
    source ∈ fullPriorCell templates full stage history index ↔
      source ∈ priorCell templates full stage history index := by
  classical
  simp [fullPriorCell]

theorem full_reached_cell_eq_pullback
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
    (witnessIn : witness ∈ priorCell templates full stage history index) :
    let completed := completedHistory templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
    let old := (sourceReordered stage history.length within witness).1.1
    let inputs := priorQuerySet templates stage history.length
      completed history old
    fullPriorCell templates full stage history index =
      pullbackCell (sourceReordered stage history.length within)
        (admittedCell (Tail := Tail stage history.length within)
          old (Finset.univ : Finset RawTable)
          (reachedWorldFiber inputs witness.2)) := by
  classical
  intro completed old inputs
  have cellEq := reached_admitted_cell_eq_free_tail_product
    templates full templateKnown templateFull stage history within
    index witness witnessIn.1 witnessIn.2
      (Finset.univ : Finset RawTable)
  dsimp only at cellEq
  ext source
  have pointwise := Set.ext_iff.mp cellEq source
  rw [mem_full_prior_cell, mem_pullback_cell]
  simpa only [Set.mem_ofPred_eq, Set.mem_preimage, Finset.mem_coe,
    Finset.mem_univ, and_true] using pointwise

theorem good_for_witness_full_cell_bound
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
    (witnessIn : witness ∈ priorCell templates full stage history index) :
    (fullPriorCell templates full stage history index).card ≤
      4097 * (goodForWitness templates full stage history within
        witness).card := by
  classical
  let completed := completedHistory templates
    (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
    (fun _ => witness.2) full ()
  let completedBound : ∀ previous,
      (completed previous).length ≤ attempts :=
    fun previous => completed_history_bound templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full () previous
  let frame := globalFrames templates
    (sourceKeys witness.1) completed completedBound stage history
  let old := (sourceReordered stage history.length within witness).1.1
  let inputs := priorQuerySet templates stage history.length
    completed history old
  have priorEq : frame.prior = inputs :=
    actual_frame_prior_eq_reached_query_set
      templates full stage history within witness
  have curveBound := curve_fiber_good_count_all_tables frame inputs
    witness.2 priorEq
  have baseEq := full_reached_cell_eq_pullback templates full
    templateKnown templateFull stage history within index witness witnessIn
  dsimp only at baseEq
  rw [baseEq]
  change
    (pullbackCell (sourceReordered stage history.length within)
      (admittedCell (Tail := Tail stage history.length within)
        old (Finset.univ : Finset RawTable)
        (reachedWorldFiber inputs witness.2))).card ≤
      4097 *
        (pullbackCell (sourceReordered stage history.length within)
          (goodCell (Tail := Tail stage history.length within) old
            (liftedFreshGood frame
              (fiberEvent inputs witness.2)))).card
  rw [pullback_cell_card, pullback_cell_card,
    admitted_cell_card, good_cell_card]
  calc
    Fintype.card (Tail stage history.length within) *
        ((Finset.univ : Finset RawTable).card *
          (reachedWorldFiber inputs witness.2).card) ≤
      Fintype.card (Tail stage history.length within) *
        (4097 * (liftedFreshGood frame
          (fiberEvent inputs witness.2)).card) :=
      Nat.mul_le_mul_left _ curveBound
    _ = 4097 * (Fintype.card (Tail stage history.length within) *
        (liftedFreshGood frame
          (fiberEvent inputs witness.2)).card) :=
      Nat.mul_left_comm _ _ _

theorem full_prior_cells_disjoint
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat) :
    Pairwise (fun first second : PriorState stage history.length =>
      Disjoint (fullPriorCell templates full stage history first)
        (fullPriorCell templates full stage history second)) := by
  intro first second different
  apply Finset.disjoint_left.mpr
  intro source inFirst inSecond
  have firstIndex := ((mem_full_prior_cell templates full stage history
    first source).mp inFirst).1
  have secondIndex := ((mem_full_prior_cell templates full stage history
    second source).mp inSecond).1
  exact different (firstIndex.symm.trans secondIndex)

theorem good_for_witness_subset_full_cell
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
    goodForWitness templates full stage history within witness ⊆
      fullPriorCell templates full stage history index := by
  classical
  intro source inGood
  let completed := completedHistory templates
    (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
    (fun _ => witness.2) full ()
  let completedBound : ∀ previous,
      (completed previous).length ≤ attempts :=
    fun previous => completed_history_bound templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full () previous
  let frame := globalFrames templates
    (sourceKeys witness.1) completed completedBound stage history
  let old := (sourceReordered stage history.length within witness).1.1
  let inputs := priorQuerySet templates stage history.length
    completed history old
  have goodCoordinate :
      sourceReordered stage history.length within source ∈
        goodCell (Tail := Tail stage history.length within) old
          (liftedFreshGood frame (fiberEvent inputs witness.2)) :=
    (mem_pullback_cell _ _ source).mp inGood
  have baseCoordinate := good_cell_subset old
    (Finset.univ : Finset RawTable)
    (reachedWorldFiber inputs witness.2)
    (liftedFreshGood frame (fiberEvent inputs witness.2))
    (curve_fiber_good_subset_all_tables frame inputs witness.2)
    goodCoordinate
  have baseEq := full_reached_cell_eq_pullback templates full
    templateKnown templateFull stage history within index witness
    ((mem_full_prior_cell templates full stage history index witness).mp
      witnessIn)
  dsimp only at baseEq
  rw [baseEq]
  exact (mem_pullback_cell _ _ source).mpr baseCoordinate

noncomputable def selectedFullGoodCell
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length) : Finset Source := by
  classical
  exact if h : ∃ witness,
      witness ∈ fullPriorCell templates full stage history index
    then goodForWitness templates full stage history within
      (Classical.choose h)
    else ∅

theorem selected_full_good_cell_subset
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length) :
    selectedFullGoodCell templates full stage history within index ⊆
      fullPriorCell templates full stage history index := by
  classical
  by_cases h : ∃ witness,
      witness ∈ fullPriorCell templates full stage history index
  · unfold selectedFullGoodCell
    simp only [dite_eq_left h]
    exact good_for_witness_subset_full_cell templates full
      templateKnown templateFull stage history within index
      (Classical.choose h) (Classical.choose_spec h)
  · unfold selectedFullGoodCell
    simp only [dite_eq_right h]
    exact Finset.empty_subset _

theorem selected_full_good_cell_card_bound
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
      4097 *
        (selectedFullGoodCell templates full stage history within index).card := by
  classical
  by_cases h : ∃ witness,
      witness ∈ fullPriorCell templates full stage history index
  · unfold selectedFullGoodCell
    simp only [dite_eq_left h]
    exact good_for_witness_full_cell_bound templates full templateKnown
      templateFull stage history within index (Classical.choose h)
      ((mem_full_prior_cell templates full stage history index
        (Classical.choose h)).mp (Classical.choose_spec h))
  · have empty : fullPriorCell templates full stage history index = ∅ := by
      ext source
      simpa using (show source ∉ fullPriorCell templates full
        stage history index from fun membership => h ⟨source, membership⟩)
    rw [empty]
    simp [selectedFullGoodCell, h]

theorem full_reached_mixture_good_mass
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    (positive : 0 < (Cryptopals.FiniteDisjointCellMixture.unionCells
      (fullPriorCell templates full stage history)).card) :
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑(Cryptopals.FiniteDisjointCellMixture.unionCells
        (fullPriorCell templates full stage history)) :
          Set Source)).real
        (↑(Cryptopals.FiniteDisjointCellMixture.unionCells
          (selectedFullGoodCell templates full stage history within)) :
          Set Source) := by
  exact Cryptopals.FiniteDisjointCellMixture.disjoint_cell_uniform_good_mass
    (fullPriorCell templates full stage history)
    (selectedFullGoodCell templates full stage history within)
    (full_prior_cells_disjoint templates full stage history)
    (selected_full_good_cell_subset templates full templateKnown templateFull
      stage history within)
    (selected_full_good_cell_card_bound templates full templateKnown templateFull
      stage history within)
    positive

theorem full_reached_union_eq_actual_reached
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts) :
    (↑(Cryptopals.FiniteDisjointCellMixture.unionCells
      (fullPriorCell templates full stage history)) : Set Source) =
      reachedSources templates full stage history := by
  classical
  have unionEq := reached_sources_eq_iUnion_prior_cells templates full
    templateKnown templateFull stage history bounded
  ext source
  rw [unionEq]
  simp only [Set.mem_iUnion, SetLike.mem_coe,
    Cryptopals.FiniteDisjointCellMixture.mem_union_cells,
    mem_full_prior_cell]

theorem full_reached_filtered_mass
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
        (↑(Cryptopals.FiniteDisjointCellMixture.unionCells
          (fun index => if select index then
            fullPriorCell templates full stage history index else ∅)) :
          Set Source) / 4097 ≤
      (uniformOn (Set.univ : Set Source)).real
        (↑(Cryptopals.FiniteDisjointCellMixture.unionCells
          (fun index => if select index then
            selectedFullGoodCell templates full stage history within index
              else ∅)) : Set Source) := by
  exact Cryptopals.FiniteFilteredCellUnconditionalMass.filtered_cell_uniform_lower_mass
    (fullPriorCell templates full stage history)
    (selectedFullGoodCell templates full stage history within)
    (full_prior_cells_disjoint templates full stage history)
    (selected_full_good_cell_subset templates full templateKnown templateFull
      stage history within)
    (selected_full_good_cell_card_bound templates full templateKnown templateFull
      stage history within)
    select

end Cryptopals.Fault66FullReachedCellMass
