import SEARefinementAmbiguity

set_option autoImplicit false
set_option Elab.async false

/-! A declined phase retains an actual declined resolve at its final
state. In particular an empty refinement list does not introduce a new
resolve: it preserves the last collection call. This is needed for the
unchecked source branch, which has no final certification call. -/
namespace Cryptopals.SEAControllerLastResolve

open SEAObservationStepContext SchoofPrimeResidue
open SEAObservationCollectionProgram (State)
open SEAControllerCollectionSchedule (Point resolve)
open SEARefinementLoopMeaning

variable {p : Nat} [Fact (Nat.Prime p)]

attribute [local irreducible] SEARefinementResidueWork.compute SEARefinementSlotWork.compute
  resolve SEAControllerFinishWork.compute SEAObservationCollectionProgram.advance

theorem step_declined (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (step : Auxiliary p) (state : State) (index spent refinements : Nat) (previous : SEAControllerFallback.Observation)
    (sound : SEAObservationCollectionMeaning.StateSound config state)
    (covered : config.verifyObservations = true → SEAObservationCollectionMeaning.Covers state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int))
    (returned : (SEARefinementStepProgram.run config root limit points step state index spent refinements).result = .ok none) :
    (resolve config root limit points
      (SEARefinementStepProgram.run config root limit points step state index spent refinements).state).result = .ok none := by
  obtain ⟨value, supplied, exactValue⟩ := SEARefinementState.residue_complete config step state index previous sound covered found same
  rw [exactValue] at supplied
  have shape := SEARefinementStepMeaning.run_shape config root limit points step state index spent refinements previous sound covered found same
  rw [shape.1]
  simp only [SEARefinementStepProgram.run, supplied,
    SEARefinementSlotWork.source_result index (residue config step) state.observations previous found] at returned
  split at returned
  · cases returned
  · assumption
  · rename_i selected _
    cases finished : (SEAControllerFinishWork.compute config.csharp p root selected
      (state.observations.set index (SEARefinementSlotWork.singleton previous (residue config step)))).result with
    | error failure => simp only [finished, Except.map, reduceCtorEq] at returned
    | ok value => simp only [finished, Except.map, Except.ok.injEq, reduceCtorEq] at returned

attribute [local irreducible] SEARefinementStepProgram.run

theorem refinement_declined (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat)
    (domain : Domain config steps state) (valid : ∀ index ∈ pending, index < state.observations.length)
    (last : (resolve config root limit points state).result = .ok none)
    (returned : (SEARefinementLoopProgram.loop config root limit points steps state spent refinements pending).result = .ok none) :
    (resolve config root limit points
      (SEARefinementLoopProgram.loop config root limit points steps state spent refinements pending).state).result = .ok none := by
  induction pending generalizing state spent refinements with
  | nil => exact last
  | cons index rest ih =>
      obtain ⟨step, previous, selected, found, same⟩ := SEARefinementState.aligned_slot steps state.observations index domain.2.2.1 (valid index List.mem_cons_self)
      have next := head_preserves config root limit points steps state index spent refinements step previous domain found same
      have tailValid : ∀ other ∈ rest, other < (SEARefinementStepProgram.run config root limit points step state index spent refinements).state.observations.length := by
        intro other member
        rw [next.2]
        exact valid other (List.mem_cons_of_mem _ member)
      simp only [SEARefinementLoopProgram.loop, selected] at returned ⊢
      split at returned
      · cases returned
      · cases returned
      · rename_i deferred
        exact ih _ _ _ next.1 tailValid
          (step_declined config root limit points step state index spent refinements previous domain.1 domain.2.2.2 found same deferred) returned

theorem collection_declined (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (state : State) (spent : Nat) (steps : List (Auxiliary p)) (nonempty : steps ≠ [])
    (returned : (SEAControllerCollectionSchedule.loop config root limit points state spent steps).result = .ok none) :
    (resolve config root limit points
      (SEAControllerCollectionSchedule.loop config root limit points state spent steps).state).result = .ok none := by
  induction steps generalizing state spent with
  | nil => exact False.elim (nonempty rfl)
  | cons step rest ih =>
      simp only [SEAControllerCollectionSchedule.loop,
        SEAObservationCollectionTotal.advance_completes config step state, ite_true] at returned ⊢
      split at returned
      · cases returned
      · rename_i selected _
        cases finished : (SEAControllerFinishWork.compute config.csharp p root selected
          (SEAObservationCollectionProgram.advance config step state).state.observations).result with
        | error failure => simp only [finished, Except.map, reduceCtorEq] at returned
        | ok value => simp only [finished, Except.map, Except.ok.injEq, reduceCtorEq] at returned
      · rename_i deferred
        cases rest with
        | nil => exact deferred
        | cons next tail => exact ih _ _ (List.cons_ne_nil _ _) returned

end Cryptopals.SEAControllerLastResolve
