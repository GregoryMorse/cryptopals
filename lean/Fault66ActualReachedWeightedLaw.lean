import Fault66SelectedGoodTerminalCover
import Fault66DirectWeightedStageEvent
import Fault66PriorStateStageBudget
import Fault66FinitePriorPartition
import Fault66SamplerExhaustionBudget
import Fault66SourceEventTotal
import Mathlib.Tactic.NormNum

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The finite ideal source obeys the adaptive weighted continuation
law on actual reached histories, counting already terminated sources as
favorable mass. No hypothetical full trace-prefix parent is needed. -/
namespace Cryptopals.Fault66ActualReachedWeightedLaw

open MeasureTheory ProbabilityTheory
open Cryptopals.FiniteGoodOrTerminalMass
open Cryptopals.Fault66SelectedGoodTerminalCover
open Cryptopals.Fault66IndexedReachedChildPartition
open Cryptopals.Fault66FullCellExistingGoodMass
open Cryptopals.Fault66FullObservedStateMass
open Cryptopals.Fault66ActualObservedPriorTranscript
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectWeightedStageEvent
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66FinitePriorPartition
open Cryptopals.Fault66PriorStateStageBudget
open Cryptopals.Fault66DirectStageEvent
open Cryptopals.Fault66SourceEventTotal
open Cryptopals.Fault66SamplerExhaustionBudget
open Cryptopals.Fault66ObservedStateFrame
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

noncomputable local instance : Fintype Source := Fintype.ofFinite _
noncomputable local instance (stage : Fin 123) :
    Fintype (PriorTraceState stage) := Fintype.ofFinite _

def observedReachedSet
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (state : PriorTraceState stage) (history : List Nat) :
    Set Source :=
  {source | actualReachedEvent templates full stage history
      source.1 source.2 ∧
    actualObservedPrior templates full stage source.1 source.2 = state}

def observedReachedChildSet
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool) (stage : Fin 123)
    (state : PriorTraceState stage) (history : List Nat)
    (choice : Nat) : Set Source :=
  actualReachedChildSet templates full stage history choice ∩
    {source | actualObservedPrior templates full stage
      source.1 source.2 = state}

theorem observed_reached_weighted_step
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (state : PriorTraceState stage)
    (history : List Nat) (within : history.length < attempts)
    [MeasurableSpace Source] [MeasurableSingletonClass Source] :
    (∑ choice : Fin (choices
      (observedFrame templates full stage state) history),
      if keep (observedFrame templates full stage state) history
          choice.val then
        (uniformOn (Set.univ : Set Source)).real
          (observedReachedSet templates full stage state
            (history ++ [choice.val]))
      else 0) ≤
      ((4096 : ℝ) / 4097) *
        (uniformOn (Set.univ : Set Source)).real
          (observedReachedSet templates full stage state history) := by
  classical
  let P := uniformOn (Set.univ : Set Source)
  let n := choices (observedFrame templates full stage state) history
  let parent : Set Source :=
    ↑(actualObservedFullReached templates full stage history state)
  let good : Set Source :=
    ↑(selectedGoodObserved templates full stage history within state)
  let child : Fin n → Set Source := fun choice =>
    observedReachedChildSet templates full stage state history choice.val
  have parentEq : parent = observedReachedSet templates full stage
      state history := by
    ext source
    simp [parent, observedReachedSet, actualObservedFullReached]
  have childEq (choice : Fin n) : child choice =
      observedReachedSet templates full stage state
        (history ++ [choice.val]) := by
    rfl
  have disjoint : Pairwise (fun first second : Fin n =>
      Disjoint (child first) (child second)) := by
    intro first second different
    apply Set.disjoint_left.mpr
    intro source inFirst inSecond
    exact (Set.disjoint_left.mp
      (actual_reached_children_disjoint templates full stage
        history n different)) inFirst.1 inSecond.1
  have measurable : ∀ choice : Fin n,
      MeasurableSet (child choice) := by
    intro choice
    exact (Set.toFinite _).measurableSet
  have subsetParent : ∀ choice : Fin n,
      child choice ⊆ parent := by
    intro choice source inChild
    rw [parentEq]
    exact ⟨actual_reached_child_implies_parent templates full stage
      history choice.val source.1 source.2 inChild.1, inChild.2⟩
  have mass : P.real parent / 4097 ≤ P.real good := by
    exact observed_full_reached_old_good_mass templates full
      templateKnown templateFull stage history within state
  have cover : good ⊆
      (parent \ ⋃ choice : Fin n, child choice) ∪
        (⋃ choice : Fin n,
          if keep (observedFrame templates full stage state)
              history choice.val then ∅ else child choice) := by
    exact selected_good_terminal_or_visited_child templates full
      templateKnown templateFull stage history within state
  have result := continuing_mass_of_good_or_terminal P parent good
    child
    (fun choice => keep (observedFrame templates full stage state)
      history choice.val)
    disjoint measurable subsetParent mass cover
  simpa only [P, parentEq, childEq] using result

theorem observed_reached_weighted_law
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123)
    (state : PriorTraceState stage)
    [MeasurableSpace Source] [MeasurableSingletonClass Source] :
    WeightedLaw (uniformOn (Set.univ : Set Source))
      (observedFrame templates full stage state)
      (observedReachedSet templates full stage state) := by
  intro history within
  exact observed_reached_weighted_step templates full templateKnown
    templateFull stage state history within

theorem actual_reached_all_stage_failures_at_most_half
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    [MeasurableSpace Source] [MeasurableSingletonClass Source] :
    (uniformOn (Set.univ : Set Source)).real
      (⋃ stage : Fin 123,
        ⋃ state : PriorTraceState stage,
          stageFailure (observedFrame templates full stage state)
            (observedReachedSet templates full stage state)) ≤
      (1 : ℝ) / 2 ^ 129 := by
  classical
  let P := uniformOn (Set.univ : Set Source)
  let observation : ∀ stage : Fin 123,
      Source → PriorTraceState stage := fun stage source =>
    actualObservedPrior templates full stage source.1 source.2
  let states : ∀ stage : Fin 123,
      PriorTraceState stage → Set Source := fun stage state =>
    stateEvent stage (observation stage) state
  have disjoint : ∀ stage : Fin 123,
      Pairwise (fun first second : PriorTraceState stage =>
        Disjoint (states stage first) (states stage second)) := by
    intro stage
    exact state_events_disjoint stage (observation stage)
  have measurable : ∀ stage : Fin 123,
      ∀ state : PriorTraceState stage,
        MeasurableSet (states stage state) := by
    intro stage state
    exact (Set.toFinite _).measurableSet
  have root : ∀ stage : Fin 123,
      ∀ state : PriorTraceState stage,
        observedReachedSet templates full stage state [] ⊆
          states stage state := by
    intro stage state source inReached
    change actualObservedPrior templates full stage source.1
      source.2 = state
    exact inReached.2
  exact partitioned_all_stages_at_most_half P PriorTraceState
    states disjoint measurable
    (observedFrame templates full)
    (observedReachedSet templates full) root
    (fun stage state => observed_reached_weighted_law templates full
      templateKnown templateFull stage state)

theorem actual_reached_wrong_or_missing_at_most_target
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable]
    (drawLaw : ∀ index : Fin requests,
      HasLaw (fun source : Source => source.1 index)
        (uniformOn (Set.univ : Set RawTable))
        (uniformOn (Set.univ : Set Source)))
    (wrongOrMissing : Set Source)
    (coverage : wrongOrMissing ⊆
      (⋃ stage : Fin 123,
        ⋃ state : PriorTraceState stage,
          stageFailure (observedFrame templates full stage state)
            (observedReachedSet templates full stage state)) ∪
        samplerExhaustion
          (fun index (source : Source) => source.1 index)) :
    (uniformOn (Set.univ : Set Source)).real wrongOrMissing ≤
      (1 : ℝ) / 2 ^ 128 := by
  let P := uniformOn (Set.univ : Set Source)
  have stages := actual_reached_all_stage_failures_at_most_half
    templates full templateKnown templateFull
  have sampler := all_uniform_raw_requests_exhaustion_at_most_half
    P (fun index (source : Source) => source.1 index) drawLaw
  calc
    P.real wrongOrMissing ≤
        P.real ((⋃ stage : Fin 123,
          ⋃ state : PriorTraceState stage,
            stageFailure (observedFrame templates full stage state)
              (observedReachedSet templates full stage state)) ∪
          samplerExhaustion
            (fun index (source : Source) => source.1 index)) :=
      measureReal_mono coverage
    _ ≤ P.real (⋃ stage : Fin 123,
          ⋃ state : PriorTraceState stage,
            stageFailure (observedFrame templates full stage state)
              (observedReachedSet templates full stage state)) +
        P.real (samplerExhaustion
          (fun index (source : Source) => source.1 index)) :=
      measureReal_union_le _ _
    _ ≤ (1 : ℝ) / 2 ^ 129 + (1 : ℝ) / 2 ^ 129 :=
      add_le_add stages sampler
    _ = (1 : ℝ) / 2 ^ 128 := by norm_num [pow_succ]

end Cryptopals.Fault66ActualReachedWeightedLaw
