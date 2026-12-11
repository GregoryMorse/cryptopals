import FiniteFilteredCellUnconditionalMass
import Fault66ActualReachedMixture

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The selected good-cell mass bound survives any restriction on the
finite actual prior-state index, including a restriction with zero mass. -/
namespace Cryptopals.Fault66FilteredSelectedMass

open MeasureTheory ProbabilityTheory
open Cryptopals.FiniteDisjointCellMixture
open Cryptopals.FiniteFilteredCellUnconditionalMass
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66IndexedPriorQuerySet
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
private abbrev PriorState (stage : Fin 123) (count : Nat) :=
  (PriorSlot stage count → RawTable) ×
    ((Point × Point) → Option Sample)

noncomputable local instance : Fintype Source := Fintype.ofFinite _
noncomputable local instance (stage : Fin 123) (count : Nat) :
    Fintype (PriorState stage count) := Fintype.ofFinite _

theorem filtered_selected_good_mass
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (select : PriorState stage history.length → Prop)
    [DecidablePred select]
    [MeasurableSpace Source] [MeasurableSingletonClass Source] :
    (uniformOn (Set.univ : Set Source)).real
        (↑(unionCells (fun index =>
          if select index then
            admittedPriorCell templates full stage history within index
          else ∅)) : Set Source) / 4097 ≤
      (uniformOn (Set.univ : Set Source)).real
        (↑(unionCells (fun index =>
          if select index then
            selectedGoodCell templates full stage history within index
          else ∅)) : Set Source) := by
  classical
  exact filtered_cell_uniform_lower_mass
    (admittedPriorCell templates full stage history within)
    (selectedGoodCell templates full stage history within)
    (admitted_prior_cells_disjoint templates full stage history within)
    (selected_good_cell_subset templates full templateKnown templateFull
      stage history within)
    (selected_good_cell_card_bound templates full templateKnown templateFull
      stage history within)
    select

end Cryptopals.Fault66FilteredSelectedMass
