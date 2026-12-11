import Fault66IndexedSourceCoordinates
import FinitePriorNextTailUniform

set_option autoImplicit false
set_option Elab.async false

/-! Instantiate the finite ideal-product source coordinates at every reached
Challenge 66 stage/trial history. This does not claim the physical OS stream
or fixed SHA implements the ideal product law. -/
namespace Cryptopals.Fault66IndexedIdealSourceLaw

open MeasureTheory ProbabilityTheory
open Cryptopals.Fault66IndexedPriorSourceFiber
open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.FinitePriorNextTailUniform

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

noncomputable local instance : Fintype Point := Fintype.ofFinite _

def priorPredicate (stage : Fin 123) (count : Nat)
    (slot : Fin requests) : Prop :=
  slot.val < stage.val * attempts + count

noncomputable local instance priorPredicateDecidable
    (stage : Fin 123) (count : Nat) :
    DecidablePred (priorPredicate stage count) := Classical.decPred _

private theorem current_not_prior
    (stage : Fin 123) (count : Nat) (within : count < attempts) :
    ¬ priorPredicate stage count (currentSlot stage count within) :=
  current_slot_fresh stage count within

abbrev Past (stage : Fin 123) (count : Nat) (within : count < attempts) :=
  Cryptopals.FinitePriorNextTailUniform.Past
    (Table := RawTable) (World := World)
    (priorPredicate stage count)
    (currentSlot stage count within)
    (current_not_prior stage count within)

noncomputable def idealCoordinates (stage : Fin 123) (count : Nat)
    (within : count < attempts) :
    Source ≃ (Past stage count within × RawTable) :=
  sourcePastNextCoordinates
    (Table := RawTable) (World := World)
    (priorPredicate stage count)
    (currentSlot stage count within)
    (current_not_prior stage count within)

noncomputable instance pastFintype
    (stage : Fin 123) (count : Nat) (within : count < attempts) :
    Fintype (Past stage count within) := by
  classical
  let split := idealCoordinates stage count within
  letI : Fintype (Past stage count within × RawTable) :=
    Fintype.ofEquiv Source split
  let embed : Past stage count within →
      Past stage count within × RawTable :=
    fun past => (past, fun _ => 0)
  letI : Finite (Past stage count within) :=
    Finite.of_injective embed
      (by intro first second equal; exact congrArg Prod.fst equal)
  exact Fintype.ofFinite _

theorem ideal_coordinates_prior
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (source : Source) :
    (idealCoordinates stage count within source).1.1 =
      priorView stage count source := rfl

theorem ideal_coordinates_current
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (source : Source) :
    (idealCoordinates stage count within source).2 =
      source.1 (currentSlot stage count within) := rfl

def reachedPriorEvent
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (fullBits : List Bool)
    (stage : Fin 123) (count : Nat) (history : List Nat)
    (past : (PriorSlot stage count → RawTable) × World) : Prop :=
  ∃ source : Source,
    priorView stage count source = past ∧
      sourceReachedHistory frames fullBits source stage count history

theorem reached_prior_event_iff
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (fullBits : List Bool)
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (history : List Nat) (source : Source) :
    sourceReachedHistory frames fullBits source stage count history ↔
      reachedPriorEvent frames fullBits stage count history
        (priorView stage count source) := by
  constructor
  · intro reached
    exact ⟨source, rfl, reached⟩
  · rintro ⟨witness, same, reached⟩
    exact (source_reached_history_iff_of_prior_view
      frames fullBits witness source stage count
      (Nat.le_of_lt within) history same).mp reached

noncomputable def reachedPast
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (fullBits : List Bool)
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (history : List Nat) : Finset (Past stage count within) := by
  classical
  exact Finset.univ.filter (fun past =>
    reachedPriorEvent frames fullBits stage count history past.1)

theorem source_reached_iff_past_member
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (fullBits : List Bool)
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (history : List Nat) (source : Source) :
    sourceReachedHistory frames fullBits source stage count history ↔
      (idealCoordinates stage count within source).1 ∈
        reachedPast frames fullBits stage count within history := by
  classical
  have factor := reached_prior_event_iff
    frames fullBits stage count within history source
  simpa only [Finset.mem_filter, Finset.mem_univ, true_and,
    reachedPast, ideal_coordinates_prior] using factor

theorem reached_past_positive_of_source
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (fullBits : List Bool)
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (history : List Nat) (source : Source)
    (reached : sourceReachedHistory frames fullBits source
      stage count history) :
    0 < (reachedPast frames fullBits stage count within history).card := by
  exact Finset.card_pos.mpr
    ⟨(idealCoordinates stage count within source).1,
      (source_reached_iff_past_member frames fullBits
        stage count within history source).mp reached⟩

theorem reached_admitted_event_eq
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (fullBits : List Bool)
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (history : List Nat) (admitted : Finset RawTable) :
    (idealCoordinates stage count within) ⁻¹'
      (((reachedPast frames fullBits stage count within history) ×ˢ
        admitted : Finset (Past stage count within × RawTable)) : Set _) =
      {source : Source |
        sourceReachedHistory frames fullBits source stage count history ∧
          source.1 (currentSlot stage count within) ∈ admitted} := by
  ext source
  change (idealCoordinates stage count within source) ∈
    (reachedPast frames fullBits stage count within history) ×ˢ
      admitted ↔
    sourceReachedHistory frames fullBits source stage count history ∧
      source.1 (currentSlot stage count within) ∈ admitted
  rw [Finset.mem_product]
  rw [← source_reached_iff_past_member frames fullBits
    stage count within history source]
  rw [ideal_coordinates_current]

theorem ideal_reached_admitted_current_uniform
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (fullBits : List Bool)
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (history : List Nat) (witness : Source)
    (witnessReached : sourceReachedHistory frames fullBits witness
      stage count history)
    (admitted : Finset RawTable)
    [MeasurableSpace Source] [MeasurableSingletonClass Source]
    [MeasurableSpace (Past stage count within × RawTable)]
    [MeasurableSingletonClass (Past stage count within × RawTable)]
    [MeasurableSpace RawTable] [MeasurableSingletonClass RawTable] :
    ((uniformOn (Set.univ : Set Source))[|
      {source : Source |
        sourceReachedHistory frames fullBits source stage count history ∧
          source.1 (currentSlot stage count within) ∈ admitted}]).map
      (fun source : Source =>
        source.1 (currentSlot stage count within)) =
      uniformOn (admitted : Set RawTable) := by
  have generic :=
    source_reached_admitted_next_uniform
      (Table := RawTable) (World := World)
      (priorPredicate stage count)
      (currentSlot stage count within)
      (current_not_prior stage count within)
      (reachedPast frames fullBits stage count within history)
      admitted
      (reached_past_positive_of_source frames fullBits stage count
        within history witness witnessReached)
  change ((uniformOn (Set.univ : Set Source))[|
    (idealCoordinates stage count within) ⁻¹'
      (((reachedPast frames fullBits stage count within history) ×ˢ
        admitted : Finset (Past stage count within × RawTable)) : Set _)]).map
      (fun source => (idealCoordinates stage count within source).2) =
        uniformOn (admitted : Set RawTable) at generic
  rw [reached_admitted_event_eq] at generic
  have currentFn :
      (fun source : Source =>
        (idealCoordinates stage count within source).2) =
      (fun source : Source =>
        source.1 (currentSlot stage count within)) := by
    funext source
    exact ideal_coordinates_current stage count within source
  rw [currentFn] at generic
  exact generic

end Cryptopals.Fault66IndexedIdealSourceLaw
