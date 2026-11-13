import SEARefinementState
import SEAControllerCollectionCallWork

set_option autoImplicit false
set_option Elab.async false

/-! One actual pending-index refinement and its following resolve/finish.
The public compute obtains its typed auxiliary from the immutable selected
slot. Alignment identifies that auxiliary with the source's previous.ell;
it is a representation proof, not an exact-residue callback or transcript.
Every failed/deferred branch retains its paid prefix. -/
namespace Cryptopals.SEARefinementStepProgram

open SEAObservationStepContext SchoofPrimeResidue
open SEAObservationCollectionProgram (State)
open SEAControllerCollectionSchedule (Point)

variable {p : Nat} [Fact (Nat.Prime p)]

structure Report where
  result : Except Unit (Option (Int × Nat))
  state : State
  work : Nat
  retained : Nat
  exactCalls : Nat
  matchingWork : Nat
  refinements : Nat
  resolveCalls : Nat

noncomputable def run (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (step : Auxiliary p) (state : State) (index spent refinements : Nat) : Report :=
  let supplied := SEARefinementResidueWork.compute config step state.cache
  let entered := supplied.work+SEARefinementSlotWork.readCost index state.observations.length+3
  match supplied.result with
  | none => ⟨.error (), state, entered+1, supplied.retained, supplied.exactCalls, spent, refinements, 0⟩
  | some value =>
      let replaced := SEARefinementSlotWork.compute index value state.observations
      match replaced.result with
      | none => ⟨.error (), state, entered+replaced.work+1, supplied.retained, supplied.exactCalls, spent, refinements, 0⟩
      | some observations =>
          let next := {state with observations := observations}
          let resolved := SEAControllerCollectionSchedule.resolve config root limit points next
          let nextSpent := spent+resolved.counter
          let paid := entered+replaced.work+SchoofCrtStepWork.charge refinements 1+resolved.work+
            SchoofCrtStepWork.charge spent resolved.counter+9
          match resolved.result with
          | .error () => ⟨.error (), next, paid+1, supplied.retained, supplied.exactCalls, nextSpent, refinements+1, 1⟩
          | .ok none => ⟨.ok none, next, paid+2, supplied.retained, supplied.exactCalls, nextSpent, refinements+1, 1⟩
          | .ok (some trace) =>
              let finished := SEAControllerFinishWork.compute config.csharp p root trace observations
              ⟨finished.result.map some, next, paid+finished.work+3, supplied.retained, supplied.exactCalls, nextSpent, refinements+1, 1⟩

def stepAt (steps : List (Auxiliary p)) (state : State)
    (aligned : state.observations.map SEAControllerFallback.Observation.ell = steps.map (fun step => (step.ell : Int)))
    (index : Nat) (within : index < state.observations.length) : Auxiliary p :=
  steps[index]'(by have length := congrArg List.length aligned; simp only [List.length_map] at length; omega)

noncomputable def compute (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (index spent refinements : Nat)
    (aligned : state.observations.map SEAControllerFallback.Observation.ell = steps.map (fun step => (step.ell : Int)))
    (within : index < state.observations.length) : Report :=
  run config root limit points (stepAt steps state aligned index within) state index spent refinements

theorem step_at_found (steps : List (Auxiliary p)) (state : State)
    (aligned : state.observations.map SEAControllerFallback.Observation.ell = steps.map (fun step => (step.ell : Int)))
    (index : Nat) (within : index < state.observations.length) :
    steps[index]? = some (stepAt steps state aligned index within) := List.getElem?_eq_getElem _

theorem step_at_alignment (steps : List (Auxiliary p)) (state : State)
    (aligned : state.observations.map SEAControllerFallback.Observation.ell = steps.map (fun step => (step.ell : Int)))
    (index : Nat) (within : index < state.observations.length) (previous : SEAControllerFallback.Observation)
    (found : state.observations[index]? = some previous) :
    previous.ell = ((stepAt steps state aligned index within).ell : Int) := by
  obtain ⟨step, old, selected, observed, same⟩ := SEARefinementState.aligned_slot steps state.observations index aligned within
  have stepEq := Option.some.inj (selected.symm.trans (step_at_found steps state aligned index within))
  have oldEq := Option.some.inj (observed.symm.trans found)
  simpa only [stepEq, oldEq] using same

end Cryptopals.SEARefinementStepProgram
