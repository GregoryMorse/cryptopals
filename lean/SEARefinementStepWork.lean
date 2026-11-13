import SEARefinementStepMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Complete price of a generated refinement transition, including cached
or fresh residue, slot read/write, both counters, resolve and possible finish.
Generated-state budgets remain explicit here; original-prefix uniform
envelopes and total controller accumulation belong to R7.4. -/
namespace Cryptopals.SEARefinementStepWork

open SEAObservationStepContext SchoofPrimeResidue
open SEAObservationCollectionProgram (State)
open SEAObservationCollectionMeaning
open SEAControllerCollectionSchedule (Point)
open SEAControllerExactCompletion

variable {p : Nat} [Fact (Nat.Prime p)]

def slotBudget (index width : Nat) (observations : List SEAControllerFallback.Observation) : Nat :=
  SEARefinementSlotWork.readCost index observations.length +
    2*(2*(SEARefinementSlotWork.ellBits observations+width+1)+1)^2+2*observations.length+8

noncomputable def nextState (config : Configuration p) (step : Auxiliary p) (state : State) (index : Nat) : State :=
  match state.observations[index]? with
  | none => state
  | some previous => SEARefinementState.update state index previous (residue config step)

noncomputable def budget (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (step : Auxiliary p) (state : State) (index spent refinements : Nat) : Nat :=
  let next := nextState config step state index
  SEARefinementResidueWork.budget config step state.cache + SEARefinementSlotWork.readCost index state.observations.length +
    slotBudget index step.ell.size state.observations + SchoofCrtStepWork.charge refinements 1 +
    SEAControllerCollectionCallWork.resolveBudget config root limit points next +
    SEAControllerCollectionCallWork.incrementBudget spent (points.length*limit) +
    SEAControllerFinishWork.budget p root (trace config) next.observations + 16

attribute [local irreducible] SEARefinementResidueWork.compute SEARefinementSlotWork.compute
  SEAControllerCollectionSchedule.resolve SEAControllerFinishWork.compute

theorem slot_complete_cost (index : Nat) (value : Int) (observations : List SEAControllerFallback.Observation)
    (width : Nat) (valueBits : value.natAbs.size ≤ width) :
    (SEARefinementSlotWork.compute index value observations).work ≤ slotBudget index width observations := by
  apply (SEARefinementSlotWork.complete_cost index value observations).trans
  unfold SEARefinementSlotWork.budget slotBudget
  gcongr

theorem run_complete_cost (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (step : Auxiliary p) (state : State) (index spent refinements : Nat) (previous : SEAControllerFallback.Observation)
    (sound : StateSound config state) (covered : config.verifyObservations = true → Covers state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int))
    (ready : PrimeReady state.observations 1) (within : |trace config| ≤ SEAControllerFinishWork.ceiling root) :
    (SEARefinementStepProgram.run config root limit points step state index spent refinements).work +
      (SEARefinementStepProgram.run config root limit points step state index spent refinements).retained ≤
      budget config root limit points step state index spent refinements := by
  obtain ⟨value, supplied, exactValue⟩ := SEARefinementState.residue_complete config step state index previous sound covered found same
  rw [exactValue] at supplied
  have fresh := SEARefinementResidueWork.complete_cost config step state.cache
  have copied := slot_complete_cost index (residue config step) state.observations step.ell.size
    (SchoofCrtStepWork.canonical_bits _ step.ell step.ell.size (residue_canonical config step) (Nat.le_refl _))
  have nextSound := SEARefinementState.sound_preserved config step state index previous (residue config step) sound found same rfl
  have nextReady := SEARefinementState.ready_preserved state index previous (residue config step) found ready
  have resolved := SEAControllerCollectionCallWork.resolve_complete_cost config root limit points _ nextSound nextReady
  have counter := SEAControllerCollectionCallWork.resolve_counter_bound config root limit points _ nextReady
  have increment := SEAControllerCollectionCallWork.increment_complete_cost spent _ (points.length*limit) counter
  have finished := SEAControllerFinishWork.complete_cost config.csharp p root (trace config)
    (SEARefinementState.update state index previous (residue config step)).observations
    (SEAControllerObservationDomain.sound_positive config _ nextSound)
  dsimp only [SEARefinementState.update] at resolved counter increment finished
  simp only [SEARefinementStepProgram.run, supplied,
    SEARefinementSlotWork.source_result index (residue config step) state.observations previous found]
  split
  · simp only [budget, nextState, found, SEARefinementState.update]
    omega
  · simp only [budget, nextState, found, SEARefinementState.update]
    omega
  · rename_i selected matched
    have actual := SEAControllerCollectionMeaning.resolve_selected_actual config root limit points _ nextSound nextReady within selected matched
    rw [actual]
    simp only [budget, nextState, found, SEARefinementState.update]
    omega

end Cryptopals.SEARefinementStepWork
