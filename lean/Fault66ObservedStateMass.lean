import Fault66ActualObservedIndexFactor
import Fault66FilteredSelectedEvent

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The finite ideal-source good-cell mass bound restricted to one
actual observed earlier-stage transcript state. -/
namespace Cryptopals.Fault66ObservedStateMass

open MeasureTheory ProbabilityTheory
open Cryptopals.FiniteDisjointCellMixture
open Cryptopals.Fault66ActualObservedIndexFactor
open Cryptopals.Fault66ActualObservedPriorTranscript
open Cryptopals.Fault66FilteredSelectedEvent
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ActualReachedEventBridge
open Cryptopals.Fault66FinitePriorTranscript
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

noncomputable def selectedActualObservedState
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (state : PriorTraceState stage) : Finset Source := by
  classical
  exact selectedActualReached templates full stage history within
    (fun index => actualObservedOnIndex templates full stage history index =
      state)

theorem mem_selected_actual_observed_state_iff
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (state : PriorTraceState stage)
    (source : Source) :
    source ∈ selectedActualObservedState templates full stage history
        within state ↔
      source ∈ actualAdmittedReached templates full stage history within ∧
        actualObservedPrior templates full stage source.1 source.2 = state := by
  classical
  simp only [selectedActualObservedState, selectedActualReached,
    Finset.mem_filter]
  rw [actual_observed_factors_through_prior_index templates full
    templateKnown templateFull stage history within source.1 source.2]

theorem observed_state_selected_good_mass
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (templateKnown : ∀ (stage : Fin 123) history,
      (templates stage history).known = full.take stage.val)
    (templateFull : ∀ (stage : Fin 123) history,
      fullBits (templates stage history) = full)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (state : PriorTraceState stage)
    [MeasurableSpace Source] [MeasurableSingletonClass Source] :
    (uniformOn (Set.univ : Set Source)).real
        (↑(selectedActualObservedState templates full stage history
          within state) : Set Source) / 4097 ≤
      (uniformOn (Set.univ : Set Source)).real
        (↑(unionCells (fun index =>
          if actualObservedOnIndex templates full stage history index =
              state then
            selectedGoodCell templates full stage history within index
          else ∅)) : Set Source) := by
  classical
  exact selected_actual_reached_good_mass templates full templateKnown
    templateFull stage history within
    (fun index => actualObservedOnIndex templates full stage history index =
      state)

end Cryptopals.Fault66ObservedStateMass
