import FiniteDisjointCellUnconditionalMass
import Fault66ActualReachedEventBridge

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The actual reached-and-admitted event has the required lower bound
relative to the full finite ideal source even when that event is empty.
The good-pair union still needs a successful-child inclusion theorem. -/
namespace Cryptopals.Fault66ActualReachedUnconditionalMass

open MeasureTheory ProbabilityTheory
open Cryptopals.FiniteDisjointCellMixture
open Cryptopals.FiniteDisjointCellUnconditionalMass
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ActualReachedEventBridge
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

theorem actual_reached_unconditional_good_mass
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    [MeasurableSpace Source] [MeasurableSingletonClass Source] :
    (uniformOn (Set.univ : Set Source)).real
        (↑(actualAdmittedReached templates full stage history within) :
          Set Source) / 4097 ≤
      (uniformOn (Set.univ : Set Source)).real
        (↑(unionCells (selectedGoodCell templates full stage history
          within)) : Set Source) := by
  classical
  rw [← union_admitted_prior_cells_eq_actual_reached templates full
    templateKnown templateFull stage history within]
  exact disjoint_cell_uniform_univ_lower_mass
    (admittedPriorCell templates full stage history within)
    (selectedGoodCell templates full stage history within)
    (admitted_prior_cells_disjoint templates full stage history within)
    (selected_good_cell_subset templates full templateKnown templateFull
      stage history within)
    (selected_good_cell_card_bound templates full templateKnown templateFull
      stage history within)

end Cryptopals.Fault66ActualReachedUnconditionalMass
