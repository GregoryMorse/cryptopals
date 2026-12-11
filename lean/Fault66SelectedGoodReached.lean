import Fault66ActualReachedEventBridge

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A selected good cell lies in the actual indexed reached event, not
merely in a synthetically supplied prior-state event. -/
namespace Cryptopals.Fault66SelectedGoodReached

open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ActualReachedEventBridge
open Cryptopals.Fault66ActualPriorStateIndex
open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.FiniteDisjointCellMixture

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

theorem selected_good_cell_reached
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
    actualReachedEvent templates full stage history source.1 source.2 := by
  classical
  have admitted : source ∈ admittedPriorCell templates full stage
      history within index :=
    selected_good_cell_subset templates full templateKnown templateFull
      stage history within index member
  have inUnion : source ∈ unionCells
      (admittedPriorCell templates full stage history within) :=
    (mem_union_cells _ source).mpr ⟨index, admitted⟩
  exact ((mem_union_admitted_prior_cells_iff templates full
    templateKnown templateFull stage history within source).mp inUnion).1

end Cryptopals.Fault66SelectedGoodReached
