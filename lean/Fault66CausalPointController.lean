import FiniteAdaptiveStreamReplay
import Fault66NativeVisitSchedule
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! A concrete online stage/trial controller. Its next reserved slot is
    computed entirely from the already consumed candidate-point transcript.
    This is the operational side of the converse stream coupling; equality
    with the precomputed `nativeVisits` list is proved separately. -/
namespace Cryptopals.Fault66CausalPointController

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials

abbrev State := Nat × Nat

def active (state : State) : Bool :=
  decide (state.1 < 123) && decide (state.2 < attempts)

def advance {G : Type*}
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (state : State) (point : G) : State :=
  if active state then
    match target state.1 point with
    | none => (state.1, state.2 + 1)
    | some _ =>
        if observe state.1 point then (state.1 + 1, 0)
        else (state.1, state.2 + 1)
  else state

def stateAfter {G : Type*}
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (history : List G) : State :=
  history.foldl (advance target observe) (0, 0)

def nextSlot {G : Type*}
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (history : List G) : Option Nat :=
  let state := stateAfter target observe history
  if active state then some (state.1 * attempts + state.2)
  else none

theorem state_after_append {G : Type*}
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (history : List G) (point : G) :
    stateAfter target observe (history ++ [point]) =
      advance target observe (stateAfter target observe history) point := by
  simp [stateAfter, List.foldl_append]

theorem next_slot_is_reserved {G : Type*}
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (history : List G) (index : Nat)
    (chosen : nextSlot target observe history = some index) :
    index < requests := by
  dsimp [nextSlot] at chosen
  split_ifs at chosen with live
  · have bounds : (stateAfter target observe history).1 < 123 ∧
        (stateAfter target observe history).2 < attempts := by
      simpa only [active, Bool.and_eq_true, decide_eq_true_eq] using live
    have stageBound := bounds.1
    have trialBound := bounds.2
    cases chosen
    unfold requests Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
    unfold attempts Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage at *
    omega

theorem stopped_state_is_absorbing {G : Type*}
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (state : State) (point : G)
    (stopped : active state = false) :
    advance target observe state point = state := by
  simp [advance, stopped]

theorem accepted_point_advances_stage {G : Type*}
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (state : State) (point : G) (live : active state = true)
    (classified : ∃ bit, target state.1 point = some bit)
    (accepted : observe state.1 point = true) :
    advance target observe state point = (state.1 + 1, 0) := by
  obtain ⟨bit, classified⟩ := classified
  simp [advance, live, classified, accepted]

theorem other_point_advances_trial {G : Type*}
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (state : State) (point : G) (live : active state = true)
    (notAccepted : target state.1 point = none ∨
      observe state.1 point = false) :
    advance target observe state point = (state.1, state.2 + 1) := by
  rcases notAccepted with unclassified | faulted
  · simp [advance, live, unclassified]
  · cases classified : target state.1 point with
    | none => simp [advance, live, classified]
    | some bit => simp [advance, live, classified, faulted]

end Cryptopals.Fault66CausalPointController
