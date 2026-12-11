import FiniteDisjointCellMixture
import Fault66ReachedCellGoodMass

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Assemble the finite family of actual indexed reached prior cells. Each
nonempty admitted cell can choose its own witnessed old raw/output fiber;
empty cells contribute zero. This is the source-side mixture, before the
counted-good event is identified with a successful child. -/
namespace Cryptopals.Fault66ActualReachedMixture

open MeasureTheory ProbabilityTheory
open Cryptopals.FiniteDisjointCellMixture
open Cryptopals.FiniteFreeTailGoodMass
open Cryptopals.Fault66ActualSourceCoordinates
open Cryptopals.Fault66ReachedCellGoodMass
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualPriorCellPartition
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66SourceTrialBridge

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
private abbrev PriorRaw (stage : Fin 123) (count : Nat) :=
  PriorSlot stage count → RawTable
private abbrev Coordinates (stage : Fin 123) (count : Nat)
    (within : count < attempts) :=
  ((PriorRaw stage count × Tail stage count within) ×
    (RawTable × World))

noncomputable local instance : Fintype Point := Fintype.ofFinite _
noncomputable local instance : Fintype Source := Fintype.ofFinite _
noncomputable local instance (stage : Fin 123) (count : Nat) :
    Fintype (PriorState stage count) := Fintype.ofFinite _

noncomputable def admittedPriorCell
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length) : Finset Source := by
  classical
  exact Finset.univ.filter (fun source =>
    source ∈ priorCell templates full stage history index ∧
      source.1 (currentSlot stage history.length within) ∈
        successfulTables)

theorem mem_admitted_prior_cell
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length)
    (source : Source) :
    source ∈ admittedPriorCell templates full stage history within index ↔
      source ∈ priorCell templates full stage history index ∧
        source.1 (currentSlot stage history.length within) ∈
          successfulTables := by
  classical
  simp [admittedPriorCell]

theorem admitted_prior_cells_disjoint
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts) :
    Pairwise (fun first second : PriorState stage history.length =>
      Disjoint
        (admittedPriorCell templates full stage history within first)
        (admittedPriorCell templates full stage history within second)) := by
  intro first second different
  apply Finset.disjoint_left.mpr
  intro source inFirst inSecond
  have firstIndex :=
    ((mem_admitted_prior_cell templates full stage history within
      first source).mp inFirst).1.1
  have secondIndex :=
    ((mem_admitted_prior_cell templates full stage history within
      second source).mp inSecond).1.1
  exact different (firstIndex.symm.trans secondIndex)

noncomputable def goodForWitness
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (witness : Source) : Finset Source := by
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
  exact pullbackCell (sourceReordered stage history.length within)
    (goodCell (Tail := Tail stage history.length within) old
      (liftedFreshGood frame (fiberEvent inputs witness.2)))

theorem good_for_witness_subset_admitted_prior_cell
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
    (witnessIn : witness ∈ admittedPriorCell templates full stage
      history within index) :
    goodForWitness templates full stage history within witness ⊆
      admittedPriorCell templates full stage history within index := by
  classical
  intro source inGood
  have witnessCell := (mem_admitted_prior_cell templates full
    stage history within index witness).mp witnessIn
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
  have baseCoordinate := good_cell_subset old successfulTables
    (reachedWorldFiber inputs witness.2)
    (liftedFreshGood frame (fiberEvent inputs witness.2))
    (curve_fiber_good_subset frame inputs witness.2)
    goodCoordinate
  have baseEq := actual_reached_admitted_set_eq_source_cell
    templates full templateKnown templateFull stage history within
    index witness witnessCell.1.1 witnessCell.1.2
  dsimp only at baseEq
  apply (mem_admitted_prior_cell templates full stage history within
    index source).mpr
  exact (Set.ext_iff.mp baseEq source).mpr
    ((mem_pullback_cell _ _ source).mpr baseCoordinate)

theorem admitted_prior_cell_eq_pullback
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
    (witnessIn : witness ∈ admittedPriorCell templates full stage
      history within index) :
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
  intro completed old inputs
  have witnessCell := (mem_admitted_prior_cell templates full
    stage history within index witness).mp witnessIn
  have setEq := actual_reached_admitted_set_eq_source_cell
    templates full templateKnown templateFull stage history within
    index witness witnessCell.1.1 witnessCell.1.2
  dsimp only at setEq
  ext source
  exact (mem_admitted_prior_cell templates full stage history within
    index source).trans (Set.ext_iff.mp setEq source)

theorem good_for_witness_card_bound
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
    (witnessIn : witness ∈ admittedPriorCell templates full stage
      history within index) :
    (admittedPriorCell templates full stage history within index).card ≤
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
  have curveBound := curve_fiber_good_count frame inputs
    witness.2 priorEq
  have baseEq := admitted_prior_cell_eq_pullback templates full
    templateKnown templateFull stage history within index witness witnessIn
  dsimp only at baseEq
  rw [baseEq]
  change
    (pullbackCell (sourceReordered stage history.length within)
      (admittedCell (Tail := Tail stage history.length within)
        old successfulTables (reachedWorldFiber inputs witness.2))).card ≤
      4097 *
        (pullbackCell (sourceReordered stage history.length within)
          (goodCell (Tail := Tail stage history.length within) old
            (liftedFreshGood frame
              (fiberEvent inputs witness.2)))).card
  rw [pullback_cell_card, pullback_cell_card,
    admitted_cell_card, good_cell_card]
  calc
    Fintype.card (Tail stage history.length within) *
        (successfulTables.card *
          (reachedWorldFiber inputs witness.2).card) ≤
      Fintype.card (Tail stage history.length within) *
        (4097 * (liftedFreshGood frame
          (fiberEvent inputs witness.2)).card) :=
      Nat.mul_le_mul_left _ curveBound
    _ = 4097 * (Fintype.card (Tail stage history.length within) *
        (liftedFreshGood frame
          (fiberEvent inputs witness.2)).card) :=
      Nat.mul_left_comm _ _ _

noncomputable def selectedGoodCell
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length) : Finset Source := by
  classical
  exact if h : ∃ witness,
      witness ∈ admittedPriorCell templates full stage history within index
    then goodForWitness templates full stage history within
      (Classical.choose h)
    else ∅

theorem selected_good_cell_subset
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
      admittedPriorCell templates full stage history within index := by
  classical
  by_cases h : ∃ witness,
      witness ∈ admittedPriorCell templates full stage history within index
  · unfold selectedGoodCell
    simp only [dite_eq_left h]
    exact good_for_witness_subset_admitted_prior_cell
      templates full templateKnown templateFull stage history within
      index (Classical.choose h) (Classical.choose_spec h)
  · unfold selectedGoodCell
    simp only [dite_eq_right h]
    exact Finset.empty_subset _

theorem selected_good_cell_card_bound
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length) :
    (admittedPriorCell templates full stage history within index).card ≤
      4097 *
        (selectedGoodCell templates full stage history within index).card := by
  classical
  by_cases h : ∃ witness,
      witness ∈ admittedPriorCell templates full stage history within index
  · unfold selectedGoodCell
    simp only [dite_eq_left h]
    exact good_for_witness_card_bound templates full templateKnown
      templateFull stage history within index (Classical.choose h)
      (Classical.choose_spec h)
  · have empty : admittedPriorCell templates full stage history within
        index = ∅ := by
      ext source
      simpa using (show source ∉ admittedPriorCell templates full
        stage history within index from
          fun membership => h ⟨source, membership⟩)
    rw [empty]
    simp [selectedGoodCell, h]

theorem actual_admitted_reached_mixture_good_mass
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    (positive : 0 < (unionCells
      (admittedPriorCell templates full stage history within)).card) :
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑(unionCells
        (admittedPriorCell templates full stage history within)) :
          Set Source)).real
        (↑(unionCells
          (selectedGoodCell templates full stage history within)) :
            Set Source) := by
  exact disjoint_cell_uniform_good_mass
    (admittedPriorCell templates full stage history within)
    (selectedGoodCell templates full stage history within)
    (admitted_prior_cells_disjoint templates full stage history within)
    (selected_good_cell_subset templates full templateKnown templateFull
      stage history within)
    (selected_good_cell_card_bound templates full templateKnown templateFull
      stage history within)
    positive

end Cryptopals.Fault66ActualReachedMixture
