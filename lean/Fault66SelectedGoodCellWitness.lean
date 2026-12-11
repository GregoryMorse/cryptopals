import Fault66ActualReachedMixture

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A selected nonempty prior-index cell carries its chosen witness, and
the source in that cell has exactly the witness's actual prior index. -/
namespace Cryptopals.Fault66SelectedGoodCellWitness

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ActualPriorCellPartition
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66IndexedPriorQuerySet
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

theorem selected_good_cell_witness
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (index : PriorState stage history.length) (source : Source)
    (member : source ∈ selectedGoodCell templates full stage history
      within index) :
    ∃ witness : Source,
      witness ∈ admittedPriorCell templates full stage history within index ∧
      actualPriorIndex templates full stage history witness.1 witness.2 =
        actualPriorIndex templates full stage history source.1 source.2 ∧
      source ∈ goodForWitness templates full stage history within witness := by
  classical
  by_cases h : ∃ witness,
      witness ∈ admittedPriorCell templates full stage history within index
  · let witness : Source := Classical.choose h
    have witnessIn : witness ∈ admittedPriorCell templates full stage
        history within index := Classical.choose_spec h
    have memberGood : source ∈ goodForWitness templates full stage
        history within witness := by
      simpa only [selectedGoodCell, dite_eq_left h] using member
    have sourceIn : source ∈ admittedPriorCell templates full stage
        history within index :=
      selected_good_cell_subset templates full templateKnown templateFull
        stage history within index member
    have witnessIndex := ((mem_admitted_prior_cell templates full
      stage history within index witness).mp witnessIn).1.1
    have sourceIndex := ((mem_admitted_prior_cell templates full
      stage history within index source).mp sourceIn).1.1
    exact ⟨witness, witnessIn, witnessIndex.trans sourceIndex.symm,
      memberGood⟩
  · have empty : selectedGoodCell templates full stage history within
        index = ∅ := by
      simp [selectedGoodCell, h]
    simp [empty] at member

end Cryptopals.Fault66SelectedGoodCellWitness
