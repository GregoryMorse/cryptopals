import Fault66ActualReachedTracePrefix
import Fault66NativeReachedPrefix
import Fault66ObservedFrameEquality
import Fault66PrefixChildPartition
import Mathlib.MeasureTheory.Measure.Real

set_option autoImplicit false
set_option Elab.async false

/-! A genuinely visited indexed child has a genuinely visited parent.
This is the nesting fact needed for a weighted law on actual reached
events, rather than on hypothetical full trace prefixes. -/
namespace Cryptopals.Fault66IndexedReachedChildPartition

open Cryptopals.Fault66NativeReachedPrefix
open Cryptopals.Fault66ActualReachedTracePrefix
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IndexedHostPremises
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66ObservedFrameEquality
open Cryptopals.Fault66PrefixChildPartition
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

theorem indexed_reached_child_implies_parent
    {Ω : Type*}
    (frames : Fin 123 → List Nat → SourceFrame)
    (draws : Fin requests → Ω → RawTable)
    (worlds : Ω → World) (full : List Bool)
    (run : Ω) (stage : Fin 123)
    (history : List Nat) (choice : Nat)
    (child : indexedReachedHistory frames draws worlds full run
      stage (history ++ [choice]).length
        (history ++ [choice])) :
    indexedReachedHistory frames draws worlds full run
      stage history.length history := by
  have childPrefix : ∃ tail,
      indexedTrace frames draws worlds run stage =
        (history ++ [choice]) ++ tail :=
    prefix_of_take _ _ child.2
  constructor
  · constructor
    · exact child.1.1
    · have visited := child.1.2
      simp only [List.length_append, List.length_singleton] at visited
      omega
  · obtain ⟨tail, same⟩ := childPrefix
    rw [same]
    simp only [List.append_assoc]
    simp

theorem actual_reached_child_implies_parent
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) (choice : Nat)
    (raw : RawSource) (world : World)
    (child : actualReachedEvent templates full stage
      (history ++ [choice]) raw world) :
    actualReachedEvent templates full stage history raw world := by
  let draws : Fin requests → Unit → RawTable :=
    fun sourceSlot _ => raw sourceSlot
  let worlds : Unit → World := fun _ => world
  let completed := completedHistory templates draws worlds full ()
  let bound : ∀ previous, (completed previous).length ≤ attempts :=
    completed_history_bound templates draws worlds full ()
  let frames := globalFrames templates (sourceKeys raw) completed bound
  change indexedReachedHistory frames draws worlds full () stage
    (history ++ [choice]).length (history ++ [choice]) at child
  change indexedReachedHistory frames draws worlds full () stage
    history.length history
  exact indexed_reached_child_implies_parent frames draws worlds full
    () stage history choice child

def actualReachedChildSet
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) (choice : Nat) : Set Source :=
  {source | actualReachedEvent templates full stage
    (history ++ [choice]) source.1 source.2}

theorem actual_reached_child_subset_parent
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) (choice : Nat) :
    actualReachedChildSet templates full stage history choice ⊆
      {source : Source | actualReachedEvent templates full stage
        history source.1 source.2} := by
  intro source child
  exact actual_reached_child_implies_parent templates full stage
    history choice source.1 source.2 child

theorem actual_reached_children_disjoint
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) (n : Nat) :
    Pairwise (fun first second : Fin n =>
      Disjoint (actualReachedChildSet templates full stage history
        first.val)
        (actualReachedChildSet templates full stage history
          second.val)) := by
  intro first second different
  apply Set.disjoint_left.mpr
  intro source firstChild secondChild
  let trace : Source → List Nat := fun source =>
    hostTrace (templates stage) (sourceKeys source.1 stage)
      source.2 attempts []
  have firstPrefix : source ∈ prefixEvent trace
      (history ++ [first.val]) :=
    actual_reached_template_prefix templates full stage
      (history ++ [first.val]) source.1 source.2 firstChild
  have secondPrefix : source ∈ prefixEvent trace
      (history ++ [second.val]) :=
    actual_reached_template_prefix templates full stage
      (history ++ [second.val]) source.1 source.2 secondChild
  exact (Set.disjoint_left.mp
    (child_prefix_disjoint trace history n different))
      firstPrefix secondPrefix

theorem actual_reached_children_mass_le_parent
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    (P : Measure Source) [IsProbabilityMeasure P]
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (history : List Nat) (n : Nat) :
    (∑ choice : Fin n,
      P.real (actualReachedChildSet templates full stage history
        choice.val)) ≤
      P.real {source : Source | actualReachedEvent templates full
        stage history source.1 source.2} := by
  classical
  have measurableChildren : ∀ choice : Fin n,
      MeasurableSet (actualReachedChildSet templates full stage
        history choice.val) := by
    intro choice
    exact (Set.toFinite _).measurableSet
  calc
    (∑ choice : Fin n,
      P.real (actualReachedChildSet templates full stage history
        choice.val)) =
      P.real (⋃ choice : Fin n,
        actualReachedChildSet templates full stage history
          choice.val) :=
      (measureReal_iUnion_fintype
        (actual_reached_children_disjoint templates full stage
          history n) measurableChildren).symm
    _ ≤ P.real {source : Source | actualReachedEvent templates full
          stage history source.1 source.2} := by
      apply measureReal_mono
      · intro source inUnion
        obtain ⟨choice, inChild⟩ := Set.mem_iUnion.mp inUnion
        exact actual_reached_child_subset_parent templates full stage
          history choice.val inChild
      · finiteness

end Cryptopals.Fault66IndexedReachedChildPartition
