import Fault66ActualPriorStateIndex
import Fault66ActualEarlierCompletedFiber
import Fault66ActualPriorCellPartition

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Equality of the actual finite prior index is equivalent to agreement on
the reached raw prefix and the shared outputs already queried there. This is
the stopping-fiber equivalence needed before counting fresh outputs. -/
namespace Cryptopals.Fault66ActualPriorIndexFiberIff

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66ActualPriorCellPartition
open Cryptopals.Fault66ActualEarlierCompletedFiber
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66GlobalPriorPairs
open Cryptopals.Fault66ProposedHistoryPairs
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

theorem prior_query_set_eq_of_earlier_completed
    (templates : Fin 123 → List Nat → SourceFrame)
    (stage : Fin 123) (count : Nat)
    (firstCompleted secondCompleted : Fin 123 → List Nat)
    (history : List Nat)
    (view : PriorSlot stage count → RawTable)
    (sameEarlier : ∀ earlier : Fin 123,
      earlier.val < stage.val →
        firstCompleted earlier = secondCompleted earlier) :
    priorQuerySet templates stage count firstCompleted history view =
      priorQuerySet templates stage count secondCompleted history view := by
  classical
  unfold priorQuerySet globalPrior previousStagePairs
  congr 1
  apply Finset.biUnion_congr rfl
  intro earlier inEarlier
  exact congrArg
    (historyPairs (templates earlier)
      (sourceKeys (extendPriorRaw stage count view) earlier))
    (sameEarlier earlier (Finset.mem_filter.mp inEarlier).2)

theorem actual_prior_index_eq_of_reached_agreement
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World)
    (sameRaw : priorRawView stage history.length firstRaw =
      priorRawView stage history.length secondRaw)
    (agree : ∀ input ∈ priorQuerySet templates stage history.length
      (completedHistory templates
        (fun sourceSlot (_ : Unit) => firstRaw sourceSlot)
        (fun _ => firstWorld) full ())
      history (priorRawView stage history.length firstRaw),
      firstWorld input = secondWorld input) :
    actualPriorIndex templates full stage history firstRaw firstWorld =
      actualPriorIndex templates full stage history secondRaw secondWorld := by
  let firstCompleted := completedHistory templates
    (fun sourceSlot (_ : Unit) => firstRaw sourceSlot)
    (fun _ => firstWorld) full ()
  let secondCompleted := completedHistory templates
    (fun sourceSlot (_ : Unit) => secondRaw sourceSlot)
    (fun _ => secondWorld) full ()
  have sameEarlier : ∀ earlier : Fin 123,
      earlier.val < stage.val →
        firstCompleted earlier = secondCompleted earlier := by
    exact actual_earlier_completed_eq_of_reached_prior
      templates firstRaw secondRaw firstWorld secondWorld full
      templateKnown templateFull stage history.length bounded
      history (le_refl _) sameRaw agree
  have sameQueries :
      priorQuerySet templates stage history.length firstCompleted history
        (priorRawView stage history.length firstRaw) =
      priorQuerySet templates stage history.length secondCompleted history
        (priorRawView stage history.length secondRaw) := by
    rw [← sameRaw]
    exact prior_query_set_eq_of_earlier_completed
      templates stage history.length firstCompleted secondCompleted
      history (priorRawView stage history.length firstRaw) sameEarlier
  change
    (priorRawView stage history.length firstRaw,
      fun input =>
        if input ∈ priorQuerySet templates stage history.length
          firstCompleted history (priorRawView stage history.length firstRaw)
        then some (firstWorld input) else none) =
    (priorRawView stage history.length secondRaw,
      fun input =>
        if input ∈ priorQuerySet templates stage history.length
          secondCompleted history (priorRawView stage history.length secondRaw)
        then some (secondWorld input) else none)
  apply Prod.ext
  · exact sameRaw
  · funext input
    by_cases inPrior : input ∈ priorQuerySet templates stage
        history.length firstCompleted history
        (priorRawView stage history.length firstRaw)
    · have inSecond : input ∈ priorQuerySet templates stage
          history.length secondCompleted history
          (priorRawView stage history.length secondRaw) :=
        sameQueries ▸ inPrior
      simp only [inPrior, inSecond, ↓reduceIte]
      exact congrArg some (agree input inPrior)
    · have notSecond : input ∉ priorQuerySet templates stage
          history.length secondCompleted history
          (priorRawView stage history.length secondRaw) := by
        rw [← sameQueries]
        exact inPrior
      simp only [inPrior, notSecond, ↓reduceIte]

theorem actual_prior_index_eq_iff_reached_agreement
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts)
    (firstRaw secondRaw : RawSource)
    (firstWorld secondWorld : World) :
    let firstCompleted := completedHistory templates
      (fun sourceSlot (_ : Unit) => firstRaw sourceSlot)
      (fun _ => firstWorld) full ()
    actualPriorIndex templates full stage history firstRaw firstWorld =
        actualPriorIndex templates full stage history secondRaw secondWorld ↔
      priorRawView stage history.length firstRaw =
        priorRawView stage history.length secondRaw ∧
      (∀ input ∈ priorQuerySet templates stage history.length
        firstCompleted history
        (priorRawView stage history.length firstRaw),
        firstWorld input = secondWorld input) := by
  intro firstCompleted
  constructor
  · intro same
    exact actual_prior_index_eq_implies_agreement
      templates full stage history firstRaw secondRaw
      firstWorld secondWorld same
  · rintro ⟨sameRaw, agree⟩
    exact actual_prior_index_eq_of_reached_agreement
      templates full templateKnown templateFull stage history bounded
      firstRaw secondRaw firstWorld secondWorld sameRaw agree

theorem prior_cell_eq_fixed_reached_fiber
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (bounded : history.length ≤ attempts)
    (index : PriorState stage history.length)
    (witness : Source)
    (witnessIndex : actualPriorIndex templates full stage history
      witness.1 witness.2 = index)
    (reached : reachedPriorEvent templates full stage history index) :
    let completed := completedHistory templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
    priorCell templates full stage history index =
      {source : Source |
        priorRawView stage history.length witness.1 =
          priorRawView stage history.length source.1 ∧
        (∀ input ∈ priorQuerySet templates stage history.length
          completed history
          (priorRawView stage history.length witness.1),
          witness.2 input = source.2 input)} := by
  intro completed
  ext source
  constructor
  · intro inCell
    have sameIndex :
        actualPriorIndex templates full stage history
          witness.1 witness.2 =
        actualPriorIndex templates full stage history
          source.1 source.2 :=
      witnessIndex.trans inCell.1.symm
    exact (actual_prior_index_eq_iff_reached_agreement
      templates full templateKnown templateFull stage history bounded
      witness.1 source.1 witness.2 source.2).mp sameIndex
  · intro fixedFiber
    have sameIndex := (actual_prior_index_eq_iff_reached_agreement
      templates full templateKnown templateFull stage history bounded
      witness.1 source.1 witness.2 source.2).mpr fixedFiber
    exact ⟨sameIndex.symm.trans witnessIndex, reached⟩

end Cryptopals.Fault66ActualPriorIndexFiberIff
