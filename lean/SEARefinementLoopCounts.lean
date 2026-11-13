import SEARefinementLoopMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Exact native refinement/resolve/Schoof counts and accumulated matching
limits. The traversal visits at most the actually generated pending length;
verified cache reuse executes no new Schoof call. -/
namespace Cryptopals.SEARefinementLoopCounts

open SEAObservationStepContext SchoofPrimeResidue SEARefinementLoopProgram SEARefinementLoopMeaning
open SEAObservationCollectionProgram (State)
open SEAControllerCollectionSchedule (Point)

variable {p : Nat} [Fact (Nat.Prime p)]

attribute [local irreducible] SEARefinementStepProgram.run

theorem exact_counts (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat)
    (domain : Domain config steps state) (valid : ∀ index ∈ pending, index < state.observations.length) :
    let result := loop config root limit points steps state spent refinements pending
    result.refinements = refinements+result.visited ∧ result.resolveCalls = result.visited ∧
      result.exactCalls = (if config.verifyObservations then 0 else 1)*result.visited := by
  induction pending generalizing state spent refinements with
  | nil => simp only [loop, Nat.add_zero, Nat.mul_zero, and_self]
  | cons index rest ih =>
      obtain ⟨step, previous, selected, found, same⟩ := SEARefinementState.aligned_slot steps state.observations index domain.2.2.1 (valid index List.mem_cons_self)
      have next := head_preserves config root limit points steps state index spent refinements step previous domain found same
      have shape := SEARefinementStepMeaning.run_shape config root limit points step state index spent refinements previous domain.1 domain.2.2.2 found same
      have tailValid : ∀ other ∈ rest, other < (SEARefinementStepProgram.run config root limit points step state index spent refinements).state.observations.length := by
        intro other member
        rw [next.2]
        exact valid other (List.mem_cons_of_mem _ member)
      have later := ih (SEARefinementStepProgram.run config root limit points step state index spent refinements).state
        (SEARefinementStepProgram.run config root limit points step state index spent refinements).matchingWork
        (SEARefinementStepProgram.run config root limit points step state index spent refinements).refinements next.1 tailValid
      simp only [loop, selected]
      split
      · simpa only [Nat.mul_one] using ⟨shape.2.1, shape.2.2.1, shape.2.2.2.1⟩
      · simpa only [Nat.mul_one] using ⟨shape.2.1, shape.2.2.1, shape.2.2.2.1⟩
      · simp only [Nat.mul_add, Nat.mul_one]
        obtain ⟨refined, resolved, exactCalls⟩ := later
        obtain ⟨_, firstRefined, firstResolved, firstExact, _⟩ := shape
        exact ⟨by omega, by omega, by omega⟩

theorem refinement_bound (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat)
    (domain : Domain config steps state) (valid : ∀ index ∈ pending, index < state.observations.length) :
    (loop config root limit points steps state spent refinements pending).refinements ≤ refinements+pending.length := by
  rw [(exact_counts config root limit points steps state spent refinements pending domain valid).1]
  exact Nat.add_le_add_left (visited_bound config root limit points steps state spent refinements pending) refinements

theorem verified_no_fresh_call (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat)
    (domain : Domain config steps state) (valid : ∀ index ∈ pending, index < state.observations.length)
    (checked : config.verifyObservations = true) :
    (loop config root limit points steps state spent refinements pending).exactCalls = 0 := by
  simpa only [checked, ite_true, Nat.zero_mul] using
    (exact_counts config root limit points steps state spent refinements pending domain valid).2.2

theorem unchecked_one_fresh_call (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat)
    (domain : Domain config steps state) (valid : ∀ index ∈ pending, index < state.observations.length)
    (unchecked : config.verifyObservations = false) :
    (loop config root limit points steps state spent refinements pending).exactCalls =
      (loop config root limit points steps state spent refinements pending).visited := by
  simpa only [unchecked, Bool.false_eq_true, ite_false, Nat.one_mul] using
    (exact_counts config root limit points steps state spent refinements pending domain valid).2.2

theorem matching_bounds (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat)
    (domain : Domain config steps state) (valid : ∀ index ∈ pending, index < state.observations.length) :
    spent ≤ (loop config root limit points steps state spent refinements pending).matchingWork ∧
      (loop config root limit points steps state spent refinements pending).matchingWork ≤ spent+pending.length*(points.length*limit) := by
  induction pending generalizing state spent refinements with
  | nil => exact ⟨Nat.le_refl _, by simp [loop]⟩
  | cons index rest ih =>
      obtain ⟨step, previous, selected, found, same⟩ := SEARefinementState.aligned_slot steps state.observations index domain.2.2.1 (valid index List.mem_cons_self)
      have next := head_preserves config root limit points steps state index spent refinements step previous domain found same
      have shape := SEARefinementStepMeaning.run_shape config root limit points step state index spent refinements previous domain.1 domain.2.2.2 found same
      have nextReady := SEARefinementState.ready_preserved state index previous (residue config step) found domain.2.1
      have counter := SEAControllerCollectionCallWork.resolve_counter_bound config root limit points _ nextReady
      have firstBounds : spent ≤ (SEARefinementStepProgram.run config root limit points step state index spent refinements).matchingWork ∧
          (SEARefinementStepProgram.run config root limit points step state index spent refinements).matchingWork ≤ spent+points.length*limit := by
        rw [shape.2.2.2.2]
        omega
      have tailValid : ∀ other ∈ rest, other < (SEARefinementStepProgram.run config root limit points step state index spent refinements).state.observations.length := by
        intro other member
        rw [next.2]
        exact valid other (List.mem_cons_of_mem _ member)
      have later := ih (SEARefinementStepProgram.run config root limit points step state index spent refinements).state
        (SEARefinementStepProgram.run config root limit points step state index spent refinements).matchingWork
        (SEARefinementStepProgram.run config root limit points step state index spent refinements).refinements next.1 tailValid
      simp only [loop, selected]
      split <;> simp only [List.length_cons, Nat.add_mul, Nat.one_mul] <;> exact ⟨by omega, by omega⟩

end Cryptopals.SEARefinementLoopCounts
