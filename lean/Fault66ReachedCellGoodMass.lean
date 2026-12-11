import Fault66ActualSourceCoordinates
import Fault66CurvePriorStateMixture

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000
set_option linter.style.haveILetI false

/-! The curve-specific good-pair count applies to any reached output fiber
that fixes exactly the previous query values. An arbitrary independent raw
tail remains free and cancels in the conditional mass. The source-coordinate
preimage of this product cell is identified in
`Fault66ActualSourceCoordinates`; the actual counted-child event and the
mixture over reached cells still need to be joined. -/
namespace Cryptopals.Fault66ReachedCellGoodMass

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66ActualSourceCoordinates
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66FullWorldFiberLift
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.FiniteFreeTailGoodMass
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66GlobalPriorPairs
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualPriorCellPartition
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev Source := RawSource × World
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev PriorRaw (stage : Fin 123) (count : Nat) :=
  PriorSlot stage count → RawTable
private abbrev Tail (stage : Fin 123) (count : Nat)
    (within : count < attempts) :=
  LaterSlot stage count within → RawTable
private abbrev Coordinates (stage : Fin 123) (count : Nat)
    (within : count < attempts) :=
  ((PriorRaw stage count × Tail stage count within) ×
    (RawTable × World))

noncomputable local instance : Fintype Point := Fintype.ofFinite _

def fiberEvent (inputs : Finset (Point × Point))
    (known world : World) : Prop :=
  ∀ input ∈ inputs, world input = known input

theorem event_worlds_eq_reached_world_fiber
    (inputs : Finset (Point × Point)) (known : World) :
    eventWorlds (fiberEvent inputs known) =
      reachedWorldFiber inputs known := by
  classical
  ext world
  simp [eventWorlds, reachedWorldFiber, fiberEvent]

theorem fiber_event_determined
    (frame : SourceFrame) (inputs : Finset (Point × Point))
    (known : World) (priorEq : frame.prior = inputs) :
    ∀ first second : World,
      (∀ input ∈ frame.prior, first input = second input) →
      (fiberEvent inputs known first ↔ fiberEvent inputs known second) := by
  intro first second agreement
  rw [priorEq] at agreement
  constructor
  · intro firstGood input member
    exact (agreement input member).symm.trans (firstGood input member)
  · intro secondGood input member
    exact (agreement input member).trans (secondGood input member)

theorem fiber_event_nonempty
    (inputs : Finset (Point × Point)) (known : World) :
    Nonempty (EventFunctions (fiberEvent inputs known)) := by
  exact ⟨⟨known, by intro input member; rfl⟩⟩

theorem curve_fiber_good_count
    (frame : SourceFrame) (inputs : Finset (Point × Point))
    (known : World) (priorEq : frame.prior = inputs) :
    successfulTables.card * (reachedWorldFiber inputs known).card ≤
      4097 * (liftedFreshGood frame (fiberEvent inputs known)).card := by
  have bound := local_curve_fiber_bound frame (fiberEvent inputs known)
    (fiber_event_determined frame inputs known priorEq)
    (fiber_event_nonempty inputs known)
  simpa only [event_worlds_eq_reached_world_fiber] using bound

theorem curve_fiber_good_subset
    (frame : SourceFrame) (inputs : Finset (Point × Point))
    (known : World) :
    liftedFreshGood frame (fiberEvent inputs known) ⊆
      successfulTables.product (reachedWorldFiber inputs known) := by
  simpa only [event_worlds_eq_reached_world_fiber] using
    (lifted_fresh_good_subset frame (fiberEvent inputs known))

theorem actual_frame_prior_eq_reached_query_set
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (witness : Source) :
    let completed := completedHistory templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
    let completedBound : ∀ previous,
        (completed previous).length ≤ attempts :=
      fun previous => completed_history_bound templates
        (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
        (fun _ => witness.2) full () previous
    let frame := globalFrames templates (sourceKeys witness.1)
      completed completedBound stage history
    frame.prior = priorQuerySet templates stage history.length
      completed history
        (sourceReordered stage history.length within witness).1.1 := by
  intro completed completedBound frame
  calc
    frame.prior = globalPrior templates (sourceKeys witness.1)
        completed stage history :=
      global_frames_prior_eq templates (sourceKeys witness.1)
        completed completedBound stage history (Nat.le_of_lt within)
    _ = priorQuerySet templates stage history.length completed history
        (priorRawView stage history.length witness.1) :=
      global_prior_factors_through_prior_raw_view templates witness.1
        stage history.length (Nat.le_of_lt within)
        completed completedBound history (Nat.le_refl _)
    _ = priorQuerySet templates stage history.length completed history
        (sourceReordered stage history.length within witness).1.1 := by
      rw [source_reordered_prior]

theorem curve_fiber_free_tail_mass
    {Old Tail : Type*} [Fintype Tail] [Nonempty Tail]
    [MeasurableSpace ((Old × Tail) × (RawTable × World))]
    [MeasurableSingletonClass ((Old × Tail) × (RawTable × World))]
    (frame : SourceFrame) (inputs : Finset (Point × Point))
    (known : World) (priorEq : frame.prior = inputs)
    (old : Old) :
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑(admittedCell (Tail := Tail) old successfulTables
        (reachedWorldFiber inputs known)) :
        Set ((Old × Tail) × (RawTable × World)))).real
        (↑(goodCell (Tail := Tail) old
          (liftedFreshGood frame (fiberEvent inputs known))) :
          Set ((Old × Tail) × (RawTable × World))) := by
  classical
  have acceptedPositive : 0 < successfulTables.card :=
    successful_tables_positive
  have worldsPositive : 0 < (reachedWorldFiber inputs known).card := by
    apply Finset.card_pos.mpr
    exact ⟨known, (mem_reached_world_fiber inputs known known).mpr
      (by intro input member; rfl)⟩
  have tailPositive : 0 < Fintype.card Tail :=
    Fintype.card_pos_iff.mpr inferInstance
  have cellPositive :
      0 < (admittedCell (Tail := Tail) old successfulTables
        (reachedWorldFiber inputs known)).card := by
    rw [admitted_cell_card]
    exact Nat.mul_pos tailPositive
      (Nat.mul_pos acceptedPositive worldsPositive)
  exact admitted_cell_good_mass old successfulTables
    (reachedWorldFiber inputs known)
    (liftedFreshGood frame (fiberEvent inputs known))
    (curve_fiber_good_subset frame inputs known)
    (curve_fiber_good_count frame inputs known priorEq)
    cellPositive

theorem actual_reached_cell_coordinate_good_mass
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (witness : Source)
    [MeasurableSpace (Coordinates stage history.length within)]
    [MeasurableSingletonClass
      (Coordinates stage history.length within)] :
    let completed := completedHistory templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
    let completedBound : ∀ previous,
        (completed previous).length ≤ attempts :=
      fun previous => completed_history_bound templates
        (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
        (fun _ => witness.2) full () previous
    let frame := globalFrames templates (sourceKeys witness.1)
      completed completedBound stage history
    let old := (sourceReordered stage history.length within witness).1.1
    let inputs := priorQuerySet templates stage history.length
      completed history old
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑(admittedCell (Tail := Tail stage history.length within)
        old successfulTables (reachedWorldFiber inputs witness.2)) :
        Set (Coordinates stage history.length within))).real
        (↑(goodCell (Tail := Tail stage history.length within) old
          (liftedFreshGood frame (fiberEvent inputs witness.2))) :
          Set (Coordinates stage history.length within)) := by
  classical
  intro completed completedBound frame old inputs
  letI : Nonempty (Tail stage history.length within) :=
    ⟨fun _ => fun _ => 0⟩
  exact curve_fiber_free_tail_mass frame inputs witness.2
    (actual_frame_prior_eq_reached_query_set
      templates full stage history within witness) old

theorem actual_reached_cell_source_good_mass
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (witness : Source)
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    [MeasurableSpace (Coordinates stage history.length within)]
    [MeasurableSingletonClass
      (Coordinates stage history.length within)] :
    let completed := completedHistory templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
    let completedBound : ∀ previous,
        (completed previous).length ≤ attempts :=
      fun previous => completed_history_bound templates
        (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
        (fun _ => witness.2) full () previous
    let frame := globalFrames templates (sourceKeys witness.1)
      completed completedBound stage history
    let old := (sourceReordered stage history.length within witness).1.1
    let inputs := priorQuerySet templates stage history.length
      completed history old
    let base := admittedCell (Tail := Tail stage history.length within)
      old successfulTables (reachedWorldFiber inputs witness.2)
    let good := goodCell (Tail := Tail stage history.length within)
      old (liftedFreshGood frame (fiberEvent inputs witness.2))
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑(pullbackCell
        (sourceReordered stage history.length within) base) :
        Set Source)).real
        (↑(pullbackCell
          (sourceReordered stage history.length within) good) :
          Set Source) := by
  classical
  intro completed completedBound frame old inputs base good
  have coordinateMass := actual_reached_cell_coordinate_good_mass
    templates full stage history within witness
  dsimp only at coordinateMass
  have included : good ⊆ base :=
    good_cell_subset old successfulTables
      (reachedWorldFiber inputs witness.2)
      (liftedFreshGood frame (fiberEvent inputs witness.2))
      (curve_fiber_good_subset frame inputs witness.2)
  rw [pullback_uniform_mass
    (sourceReordered stage history.length within) base good included]
  exact coordinateMass

theorem actual_reached_admitted_set_eq_source_cell
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : (PriorSlot stage history.length → RawTable) ×
      ((Point × Point) → Option Sample))
    (witness : Source)
    (witnessIndex : actualPriorIndex templates full stage history
      witness.1 witness.2 = index)
    (reached : reachedPriorEvent templates full stage history index) :
    let completed := completedHistory templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
    let old := (sourceReordered stage history.length within witness).1.1
    let inputs := priorQuerySet templates stage history.length
      completed history old
    let base := admittedCell (Tail := Tail stage history.length within)
      old successfulTables (reachedWorldFiber inputs witness.2)
    {source : Source |
      source ∈ priorCell templates full stage history index ∧
        source.1 (currentSlot stage history.length within) ∈
          successfulTables} =
      (↑(pullbackCell
        (sourceReordered stage history.length within) base) :
        Set Source) := by
  intro completed old inputs base
  have cellEq := reached_admitted_cell_eq_free_tail_product
    templates full templateKnown templateFull stage history within
    index witness witnessIndex reached successfulTables
  dsimp only at cellEq
  calc
    {source : Source |
      source ∈ priorCell templates full stage history index ∧
        source.1 (currentSlot stage history.length within) ∈
          successfulTables} =
        (sourceReordered stage history.length within) ⁻¹'
          (↑base : Set (Coordinates stage history.length within)) := cellEq
    _ = (↑(pullbackCell
        (sourceReordered stage history.length within) base) :
          Set Source) := by
      ext source
      exact (mem_pullback_cell _ _ source).symm

theorem actual_reached_admitted_good_mass
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : (PriorSlot stage history.length → RawTable) ×
      ((Point × Point) → Option Sample))
    (witness : Source)
    (witnessIndex : actualPriorIndex templates full stage history
      witness.1 witness.2 = index)
    (reached : reachedPriorEvent templates full stage history index)
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    [MeasurableSpace (Coordinates stage history.length within)]
    [MeasurableSingletonClass
      (Coordinates stage history.length within)] :
    let completed := completedHistory templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
    let completedBound : ∀ previous,
        (completed previous).length ≤ attempts :=
      fun previous => completed_history_bound templates
        (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
        (fun _ => witness.2) full () previous
    let frame := globalFrames templates (sourceKeys witness.1)
      completed completedBound stage history
    let old := (sourceReordered stage history.length within witness).1.1
    let inputs := priorQuerySet templates stage history.length
      completed history old
    let good := goodCell (Tail := Tail stage history.length within)
      old (liftedFreshGood frame (fiberEvent inputs witness.2))
    (1 : ℝ) / 4097 ≤
      (uniformOn
        {source : Source |
          source ∈ priorCell templates full stage history index ∧
            source.1 (currentSlot stage history.length within) ∈
              successfulTables}).real
        (↑(pullbackCell
          (sourceReordered stage history.length within) good) :
          Set Source) := by
  classical
  intro completed completedBound frame old inputs good
  have cellEq := actual_reached_admitted_set_eq_source_cell
    templates full templateKnown templateFull stage history within
    index witness witnessIndex reached
  dsimp only at cellEq
  rw [cellEq]
  exact actual_reached_cell_source_good_mass
    templates full stage history within witness

end Cryptopals.Fault66ReachedCellGoodMass
