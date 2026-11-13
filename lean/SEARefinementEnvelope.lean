import SEAControllerStateEnvelope
import SEARefinementLoopMeaning

set_option autoImplicit false
set_option Elab.async false

/-! The original-selected state envelope survives every actual in-place
refinement, deferred call and first return. The immutable auxiliary list
used for slot access may be a selected prefix of the outer envelope list. -/
namespace Cryptopals.SEARefinementEnvelope

open SEAObservationStepContext SchoofPrimeResidue
open SEAObservationCollectionProgram (State)
open SEAControllerCollectionSchedule (Point)
open SEAControllerStateEnvelope SEARefinementLoopMeaning SEARefinementLoopProgram

variable {p : Nat} [Fact (Nat.Prime p)]

theorem update_invariant (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (step : Auxiliary p) (index : Nat) (previous : SEAControllerFallback.Observation)
    (invariant : Invariant config selected state) (found : state.observations[index]? = some previous)
    (same : previous.ell = (step.ell : Int)) :
    Invariant config selected (SEARefinementState.update state index previous (residue config step)) := by
  refine ⟨SEARefinementState.sound_preserved config step state index previous (residue config step)
    invariant.sound found same rfl, ?_, ?_, invariant.ordinary⟩
  · rw [SEARefinementState.moduli_preserved state index previous (residue config step) found]
    exact invariant.moduliPrefix
  · simpa only [SEAObservationCollectionWork.Bounded, SEARefinementState.update, List.length_set] using invariant.storage

attribute [local irreducible] SEARefinementStepProgram.run

theorem step_invariant (config : Configuration p) (selected : List (Auxiliary p)) (root limit : Nat)
    (points : List (Point config)) (step : Auxiliary p) (state : State) (index spent refinements : Nat)
    (previous : SEAControllerFallback.Observation) (invariant : Invariant config selected state)
    (covered : config.verifyObservations = true → SEAObservationCollectionMeaning.Covers state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int)) :
    Invariant config selected (SEARefinementStepProgram.run config root limit points step state index spent refinements).state := by
  rw [(SEARefinementStepMeaning.run_shape config root limit points step state index spent refinements previous
    invariant.sound covered found same).1]
  exact update_invariant config selected state step index previous invariant found same

theorem loop_invariant (config : Configuration p) (selected : List (Auxiliary p)) (root limit : Nat)
    (points : List (Point config)) (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat)
    (domain : Domain config steps state) (valid : ∀ index ∈ pending, index < state.observations.length)
    (invariant : Invariant config selected state) :
    Invariant config selected (loop config root limit points steps state spent refinements pending).state := by
  induction pending generalizing state spent refinements with
  | nil => exact invariant
  | cons index rest ih =>
      obtain ⟨step, previous, accessed, found, same⟩ := SEARefinementState.aligned_slot steps state.observations index
        domain.2.2.1 (valid index List.mem_cons_self)
      have next := head_preserves config root limit points steps state index spent refinements step previous domain found same
      have nextInvariant := step_invariant config selected root limit points step state index spent refinements previous
        invariant domain.2.2.2 found same
      have tailValid : ∀ other ∈ rest, other < (SEARefinementStepProgram.run config root limit points step state index spent refinements).state.observations.length := by
        intro other member
        rw [next.2]
        exact valid other (List.mem_cons_of_mem _ member)
      simp only [loop, accessed]
      split
      · exact nextInvariant
      · exact nextInvariant
      · exact ih _ _ _ next.1 tailValid nextInvariant

theorem start_invariant (config : Configuration p) (selected : List (Auxiliary p)) (root limit : Nat)
    (points : List (Point config)) (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat)
    (domain : Domain config steps state) (invariant : Invariant config selected state) :
    Invariant config selected (start config root limit points steps state spent refinements).state :=
  loop_invariant config selected root limit points steps state spent refinements _ domain
    (SEAPendingIndexMeaning.valid_index config.verifyObservations state.observations) invariant

end Cryptopals.SEARefinementEnvelope
