import Fault66ActualPriorStateIndex
import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Partition the actual indexed reached-history source event into disjoint
finite prior-state cells. The source law within each cell is not asserted. -/
namespace Cryptopals.Fault66ActualPriorCellPartition

open MeasureTheory
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66NativeReachedPrefix
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66IdealOutcomeCount

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev Source := RawSource × World
private abbrev PriorState (stage : Fin 123) (count : Nat) :=
  (PriorSlot stage count → RawTable) ×
    ((Point × Point) → Option Sample)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

noncomputable local instance (stage : Fin 123) (count : Nat) :
    Fintype (PriorState stage count) :=
  Fintype.ofFinite _

noncomputable def reachedSources
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) : Set Source :=
  {source | actualReachedEvent templates full stage history
    source.1 source.2}

noncomputable def priorCell
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat)
    (index : PriorState stage history.length) : Set Source :=
  {source | actualPriorIndex templates full stage history
      source.1 source.2 = index ∧
    reachedPriorEvent templates full stage history index}

theorem prior_cells_disjoint
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) :
    Pairwise (fun first second : PriorState stage history.length =>
      Disjoint (priorCell templates full stage history first)
        (priorCell templates full stage history second)) := by
  intro first second different
  apply Set.disjoint_left.mpr
  intro source inFirst inSecond
  exact different (inFirst.1.symm.trans inSecond.1)

theorem reached_sources_eq_iUnion_prior_cells
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts) :
    reachedSources templates full stage history =
      ⋃ index : PriorState stage history.length,
        priorCell templates full stage history index := by
  ext source
  constructor
  · intro reached
    let index := actualPriorIndex templates full stage history
      source.1 source.2
    have factor : reachedPriorEvent templates full stage history
        index := by
      exact (actual_reached_event_factors_through_prior_index
        templates full templateKnown templateFull stage history bounded
        source.1 source.2).mp reached
    exact Set.mem_iUnion.mpr ⟨index, rfl, factor⟩
  · intro inUnion
    obtain ⟨index, same, factor⟩ := Set.mem_iUnion.mp inUnion
    change actualReachedEvent templates full stage history
      source.1 source.2
    exact (actual_reached_event_factors_through_prior_index
      templates full templateKnown templateFull stage history bounded
      source.1 source.2).mpr (same ▸ factor)

theorem finite_prior_cell_index
    (stage : Fin 123) (history : List Nat) :
    Finite (PriorState stage history.length) :=
  prior_state_finite stage history.length

theorem reached_mass_eq_sum_prior_cells
    [MeasurableSpace Source]
    (P : Measure Source) [IsFiniteMeasure P]
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts)
    (measurableCells : ∀ index : PriorState stage history.length,
      MeasurableSet (priorCell templates full stage history index)) :
    P.real (reachedSources templates full stage history) =
      ∑ index : PriorState stage history.length,
        P.real (priorCell templates full stage history index) := by
  classical
  rw [reached_sources_eq_iUnion_prior_cells templates full
    templateKnown templateFull stage history bounded]
  exact measureReal_iUnion_fintype
    (prior_cells_disjoint templates full stage history)
    measurableCells (by intro index; exact measure_ne_top P _)

end Cryptopals.Fault66ActualPriorCellPartition
