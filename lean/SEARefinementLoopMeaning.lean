import SEARefinementLoopProgram

set_option autoImplicit false
set_option Elab.async false

/-! Generated-domain invariants and first-return mathematics for the actual
refinement traversal. Each pending index is looked up in the original
selected auxiliaries; every update preserves slot identity and cache data. -/
namespace Cryptopals.SEARefinementLoopMeaning

open SEAObservationStepContext SchoofPrimeResidue SEARefinementLoopProgram
open SEAObservationCollectionProgram (State)
open SEAObservationCollectionMeaning
open SEAControllerCollectionSchedule (Point)
open SEAControllerExactCompletion

variable {p : Nat} [Fact (Nat.Prime p)]

def Domain (config : Configuration p) (steps : List (Auxiliary p)) (state : State) : Prop :=
  StateSound config state ∧ PrimeReady state.observations 1 ∧
    state.observations.map SEAControllerFallback.Observation.ell = steps.map (fun step => (step.ell : Int)) ∧
    (config.verifyObservations = true → Covers state)

attribute [local irreducible] SEARefinementStepProgram.run

theorem head_preserves (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (index spent refinements : Nat) (step : Auxiliary p)
    (previous : SEAControllerFallback.Observation) (domain : Domain config steps state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int)) :
    Domain config steps (SEARefinementStepProgram.run config root limit points step state index spent refinements).state ∧
      (SEARefinementStepProgram.run config root limit points step state index spent refinements).state.observations.length = state.observations.length := by
  have shape := SEARefinementStepMeaning.run_shape config root limit points step state index spent refinements previous
    domain.1 domain.2.2.2 found same
  rw [shape.1]
  refine ⟨⟨SEARefinementState.sound_preserved config step state index previous (residue config step) domain.1 found same rfl,
    SEARefinementState.ready_preserved state index previous (residue config step) found domain.2.1,
    (SEARefinementState.moduli_preserved state index previous (residue config step) found).trans domain.2.2.1,
    fun checked => SEARefinementState.covers_preserved state index previous (residue config step) (domain.2.2.2 checked) found⟩, ?_⟩
  simp only [SEARefinementState.update, List.length_set]

theorem domain_preserved (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat)
    (domain : Domain config steps state) (valid : ∀ index ∈ pending, index < state.observations.length) :
    Domain config steps (loop config root limit points steps state spent refinements pending).state := by
  induction pending generalizing state spent refinements with
  | nil => exact domain
  | cons index rest ih =>
      obtain ⟨step, previous, selected, found, same⟩ := SEARefinementState.aligned_slot steps state.observations index domain.2.2.1 (valid index List.mem_cons_self)
      have next := head_preserves config root limit points steps state index spent refinements step previous domain found same
      have tailValid : ∀ other ∈ rest, other < (SEARefinementStepProgram.run config root limit points step state index spent refinements).state.observations.length := by
        intro other member
        rw [next.2]
        exact valid other (List.mem_cons_of_mem _ member)
      simp only [loop, selected]
      split
      · exact next.1
      · exact next.1
      · exact ih _ _ _ next.1 tailValid

theorem loop_no_error (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat)
    (domain : Domain config steps state) (valid : ∀ index ∈ pending, index < state.observations.length)
    (within : |trace config| ≤ SEAControllerFinishWork.ceiling root) :
    (loop config root limit points steps state spent refinements pending).result ≠ .error () := by
  induction pending generalizing state spent refinements with
  | nil => simp only [loop, ne_eq, reduceCtorEq, not_false_eq_true]
  | cons index rest ih =>
      obtain ⟨step, previous, selected, found, same⟩ := SEARefinementState.aligned_slot steps state.observations index domain.2.2.1 (valid index List.mem_cons_self)
      have next := head_preserves config root limit points steps state index spent refinements step previous domain found same
      have tailValid : ∀ other ∈ rest, other < (SEARefinementStepProgram.run config root limit points step state index spent refinements).state.observations.length := by
        intro other member
        rw [next.2]
        exact valid other (List.mem_cons_of_mem _ member)
      have safe := SEARefinementStepMeaning.run_no_error config root limit points step state index spent refinements previous
        domain.1 domain.2.2.2 found same domain.2.1 within
      simp only [loop, selected]
      split
      · exact False.elim (safe (by assumption))
      · simp
      · exact ih _ _ _ next.1 tailValid

theorem returned_cardinality (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat)
    (domain : Domain config steps state) (valid : ∀ index ∈ pending, index < state.observations.length)
    (within : |trace config| ≤ SEAControllerFinishWork.ceiling root) (value : Int × Nat)
    (returned : (loop config root limit points steps state spent refinements pending).result = .ok (some value)) :
    value.1 = (Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point : Int) := by
  induction pending generalizing state spent refinements with
  | nil => cases returned
  | cons index rest ih =>
      obtain ⟨step, previous, selected, found, same⟩ := SEARefinementState.aligned_slot steps state.observations index domain.2.2.1 (valid index List.mem_cons_self)
      have next := head_preserves config root limit points steps state index spent refinements step previous domain found same
      have tailValid : ∀ other ∈ rest, other < (SEARefinementStepProgram.run config root limit points step state index spent refinements).state.observations.length := by
        intro other member
        rw [next.2]
        exact valid other (List.mem_cons_of_mem _ member)
      simp only [loop, selected] at returned
      split at returned
      · cases returned
      · rename_i other got
        have equal := Option.some.inj (Except.ok.inj returned)
        rw [← equal]
        exact SEARefinementStepMeaning.returned_cardinality config root limit points step state index spent refinements previous
          domain.1 domain.2.2.2 found same domain.2.1 within other got
      · exact ih _ _ _ next.1 tailValid returned

theorem visited_bound (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat) :
    (loop config root limit points steps state spent refinements pending).visited ≤ pending.length := by
  induction pending generalizing state spent refinements with
  | nil => exact Nat.le_refl _
  | cons index rest ih =>
      rw [loop]
      split
      · simp only [List.length_cons]; omega
      · rename_i step selected
        have later := ih (SEARefinementStepProgram.run config root limit points step state index spent refinements).state
          (SEARefinementStepProgram.run config root limit points step state index spent refinements).matchingWork
          (SEARefinementStepProgram.run config root limit points step state index spent refinements).refinements
        dsimp only
        split <;> dsimp only <;> simp only [List.length_cons] <;> omega

theorem collected_domain (config : Configuration p) (steps : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton steps) 1) :
    Domain config steps (SEAObservationCollectionProgram.collect config steps).state := by
  refine ⟨collect_sound config steps, SEAControllerObservationDomain.collected_ready config steps ready,
    SEAObservationCollectionTotal.collected_moduli config steps, ?_⟩
  intro checked
  exact loop_covers config SEAObservationCollectionProgram.initial steps checked
    (by simp [Covers, SEAObservationCollectionProgram.initial])

theorem start_no_error (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (domain : Domain config steps state)
    (within : |trace config| ≤ SEAControllerFinishWork.ceiling root) :
    (start config root limit points steps state spent refinements).result ≠ .error () := by
  exact loop_no_error config root limit points steps state spent refinements _ domain
    (SEAPendingIndexMeaning.valid_index config.verifyObservations state.observations) within

end Cryptopals.SEARefinementLoopMeaning
