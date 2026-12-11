import Fault66IndexedPriorSourceFiber
import FinitePriorNextTailCoordinates

set_option autoImplicit false
set_option Elab.async false

/-! The 66 indexed ideal source has a literal prior/current/tail coordinate
split. The shared output function belongs to the prior component. This is a
source-state bijection and event factor, not yet a probability-law claim. -/
namespace Cryptopals.Fault66IndexedSourceCoordinates

open Cryptopals.Fault66IndexedPriorSourceFiber

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point →
  Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

def currentSlot (stage : Fin 123) (count : Nat)
    (within : count < attempts) : Fin requests := by
  refine ⟨stage.val * attempts + count, ?_⟩
  change stage.val * 430080 + count < 123 * 430080
  have countBound : count < 430080 := within
  omega

theorem current_slot_fresh
    (stage : Fin 123) (count : Nat)
    (within : count < attempts) :
    ¬ (currentSlot stage count within).val <
      stage.val * attempts + count := by
  simp [currentSlot]

def LaterSlot (stage : Fin 123) (count : Nat)
    (within : count < attempts) :=
  Cryptopals.FinitePriorNextTailCoordinates.Tail
    (fun slot : Fin requests =>
      slot.val < stage.val * attempts + count)
    (currentSlot stage count within)
    (current_slot_fresh stage count within)

/-- The complete indexed source is uniquely its prior tables and one shared
output function, the current raw table, and all later raw tables. -/
def sourceCoordinates (stage : Fin 123) (count : Nat)
    (within : count < attempts) :
    Source ≃ ((PriorSlot stage count → RawTable) × World) ×
      (RawTable × (LaterSlot stage count within → RawTable)) :=
  Cryptopals.FinitePriorNextTailCoordinates.sourceCoordinates
    (Table := RawTable) (World := World)
    (fun slot : Fin requests =>
      slot.val < stage.val * attempts + count)
    (currentSlot stage count within)
    (current_slot_fresh stage count within)

theorem source_coordinates_prior
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (source : Source) :
    (sourceCoordinates stage count within source).1 =
      priorView stage count source := rfl

theorem source_coordinates_current
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (source : Source) :
    (sourceCoordinates stage count within source).2.1 =
      source.1 (currentSlot stage count within) := rfl

theorem source_coordinates_reached_event
    (frames : Fin 123 → List Nat →
      Cryptopals.Fault66SourceTrialBridge.SourceFrame)
    (fullBits : List Bool)
    (stage : Fin 123) (count : Nat) (within : count < attempts)
    (history : List Nat) :
    ∃ priorEvent : ((PriorSlot stage count → RawTable) × World) → Prop,
      ∀ source : Source,
        sourceReachedHistory frames fullBits source stage count history ↔
          priorEvent (sourceCoordinates stage count within source).1 := by
  obtain ⟨priorEvent, factor⟩ :=
    source_reached_history_factors_through_prior_view
      frames fullBits stage count (Nat.le_of_lt within) history
  exact ⟨priorEvent, fun source => by
    simpa only [source_coordinates_prior] using factor source⟩

end Cryptopals.Fault66IndexedSourceCoordinates
