import SEARefinementStepProgram
import SEAControllerCollectionEntry

set_option autoImplicit false
set_option Elab.async false

/-! Exact residue, state, call counts and accepted order of each actual
refinement. Cache coverage is derived at phase entry and preserved; fresh
manual Schoof correctness/cost is reused instead of an assumed callback. -/
namespace Cryptopals.SEARefinementStepMeaning

open SEAObservationStepContext SchoofPrimeResidue SEARefinementStepProgram
open SEAObservationCollectionProgram (State)
open SEAObservationCollectionMeaning
open SEAControllerCollectionSchedule (Point)
open SEAControllerExactCompletion SEAControllerPrimePartition59

variable {p : Nat} [Fact (Nat.Prime p)]

attribute [local irreducible] SEARefinementResidueWork.compute SEARefinementSlotWork.compute
  SEAControllerCollectionSchedule.resolve SEAControllerFinishWork.compute

theorem run_shape (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (step : Auxiliary p) (state : State) (index spent refinements : Nat) (previous : SEAControllerFallback.Observation)
    (sound : StateSound config state) (covered : config.verifyObservations = true → Covers state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int)) :
    let result := run config root limit points step state index spent refinements
    let next := SEARefinementState.update state index previous (residue config step)
    result.state = next ∧ result.refinements = refinements+1 ∧ result.resolveCalls = 1 ∧
      result.exactCalls = (if config.verifyObservations then 0 else 1) ∧
      result.matchingWork = spent+(SEAControllerCollectionSchedule.resolve config root limit points next).counter := by
  obtain ⟨value, supplied, exactValue⟩ := SEARefinementState.residue_complete config step state index previous sound covered found same
  rw [exactValue] at supplied
  simp only [run, supplied, SEARefinementSlotWork.source_result index (residue config step) state.observations previous found]
  split <;> exact ⟨rfl, rfl, rfl, SEARefinementResidueWork.exact_calls config step state.cache, rfl⟩

theorem run_sound (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (step : Auxiliary p) (state : State) (index spent refinements : Nat) (previous : SEAControllerFallback.Observation)
    (sound : StateSound config state) (covered : config.verifyObservations = true → Covers state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int)) :
    StateSound config (run config root limit points step state index spent refinements).state := by
  rw [(run_shape config root limit points step state index spent refinements previous sound covered found same).1]
  exact SEARefinementState.sound_preserved config step state index previous (residue config step) sound found same rfl

theorem run_no_error (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (step : Auxiliary p) (state : State) (index spent refinements : Nat) (previous : SEAControllerFallback.Observation)
    (sound : StateSound config state) (covered : config.verifyObservations = true → Covers state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int))
    (ready : PrimeReady state.observations 1) (within : |trace config| ≤ SEAControllerFinishWork.ceiling root) :
    (run config root limit points step state index spent refinements).result ≠ .error () := by
  obtain ⟨value, supplied, exactValue⟩ := SEARefinementState.residue_complete config step state index previous sound covered found same
  rw [exactValue] at supplied
  have nextSound := SEARefinementState.sound_preserved config step state index previous (residue config step) sound found same rfl
  have nextReady := SEARefinementState.ready_preserved state index previous (residue config step) found ready
  have safe := SEAControllerCollectionMeaning.resolve_no_error config root limit points _ nextSound nextReady
  simp only [run, supplied, SEARefinementSlotWork.source_result index (residue config step) state.observations previous found]
  split
  · exact False.elim (safe (by assumption))
  · simp
  · rename_i selected returned
    have finished := SEAControllerCollectionMeaning.finish_selected config root limit points _ nextSound nextReady within selected returned
    dsimp only [SEARefinementState.update] at finished
    rw [finished]
    simp only [Except.map, ne_eq, reduceCtorEq, not_false_eq_true]

theorem returned_order (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (step : Auxiliary p) (state : State) (index spent refinements : Nat) (previous : SEAControllerFallback.Observation)
    (sound : StateSound config state) (covered : config.verifyObservations = true → Covers state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int))
    (ready : PrimeReady state.observations 1) (within : |trace config| ≤ SEAControllerFinishWork.ceiling root)
    (value : Int × Nat) (returned : (run config root limit points step state index spent refinements).result = .ok (some value)) :
    value.1 = (p : Int)+1-trace config := by
  obtain ⟨fresh, supplied, exactValue⟩ := SEARefinementState.residue_complete config step state index previous sound covered found same
  rw [exactValue] at supplied
  have nextSound := SEARefinementState.sound_preserved config step state index previous (residue config step) sound found same rfl
  have nextReady := SEARefinementState.ready_preserved state index previous (residue config step) found ready
  simp only [run, supplied, SEARefinementSlotWork.source_result index (residue config step) state.observations previous found] at returned
  split at returned
  · cases returned
  · cases returned
  · rename_i selected matched
    have finished := SEAControllerCollectionMeaning.finish_selected config root limit points _ nextSound nextReady within selected matched
    dsimp only [SEARefinementState.update] at finished
    rw [finished] at returned
    have samePair := Option.some.inj (Except.ok.inj returned)
    exact (congrArg Prod.fst samePair).symm

theorem returned_cardinality (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (step : Auxiliary p) (state : State) (index spent refinements : Nat) (previous : SEAControllerFallback.Observation)
    (sound : StateSound config state) (covered : config.verifyObservations = true → Covers state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int))
    (ready : PrimeReady state.observations 1) (within : |trace config| ≤ SEAControllerFinishWork.ceiling root)
    (value : Int × Nat) (returned : (run config root limit points step state index spent refinements).result = .ok (some value)) :
    value.1 = (Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point : Int) := by
  have correct := returned_order config root limit points step state index spent refinements previous sound covered found same ready within value returned
  unfold SEAObservationStepContext.trace SchoofGeneralFrobenius.actualTrace at correct
  omega

theorem compute_no_error (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (index spent refinements : Nat)
    (aligned : state.observations.map SEAControllerFallback.Observation.ell = steps.map (fun step => (step.ell : Int)))
    (indexBound : index < state.observations.length) (sound : StateSound config state)
    (covered : config.verifyObservations = true → Covers state) (ready : PrimeReady state.observations 1)
    (within : |trace config| ≤ SEAControllerFinishWork.ceiling root) :
    (compute config root limit points steps state index spent refinements aligned indexBound).result ≠ .error () := by
  have found : state.observations[index]? = some state.observations[index] := List.getElem?_eq_getElem indexBound
  exact run_no_error config root limit points _ state index spent refinements _ sound covered found
    (step_at_alignment steps state aligned index indexBound _ found) ready within

end Cryptopals.SEARefinementStepMeaning
