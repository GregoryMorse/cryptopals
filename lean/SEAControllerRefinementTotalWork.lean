import SEAControllerWeightedIndices
import SEAUniformControllerCalls
import SEAControllerCompletionMeaning
import SEAControllerReachedEnvelope

set_option autoImplicit false
set_option Elab.async false

/-! Total actual refinement price. Unique source indices charge each
original auxiliary at most once. The induction carries the remaining
matching/refinement capacities and preserves generated state domains.
Pending preparation and outer selected-slot accesses are paid as well. -/
namespace Cryptopals.SEAControllerRefinementTotalWork

open SEAObservationStepContext SchoofPrimeResidue
open SEAObservationCollectionProgram (State)
open SEARefinementLoopMeaning SEAControllerStateEnvelope SEAUniformControllerCalls
open SEAControllerWeightedIndices

variable {p : Nat} [Fact (Nat.Prime p)]

noncomputable def unit (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat) (step : Auxiliary p) : Nat :=
  refinementPrice config selected step limit+SEAUniformAdministration.readPrice selected+6

noncomputable def indexedBudget (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat) (pending : List Nat) : Nat :=
  (pending.map (atWeight selected (unit config selected limit))).sum+1

noncomputable def budget (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat) : Nat :=
  SEAUniformAdministration.pendingPrice selected+(selected.map (unit config selected limit)).sum+4

attribute [local irreducible] SEARefinementStepProgram.run refinementPrice

theorem loop_complete_cost (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat)
    (state : State) (spent refinements : Nat) (pending : List Nat) (domain : Domain config selected state)
    (invariant : Invariant config selected state) (valid : ∀ index ∈ pending, index < state.observations.length)
    (room : spent+pending.length*SEAUniformAdministration.matchCap (p := p) limit ≤ SEAUniformAdministration.counterCap selected limit)
    (refinementRoom : refinements+pending.length ≤ selected.length) :
    (SEARefinementLoopProgram.loop config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) selected state spent refinements pending).work+
    (SEARefinementLoopProgram.loop config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) selected state spent refinements pending).retained ≤
      indexedBudget config selected limit pending := by
  induction pending generalizing state spent refinements with
  | nil => simp only [SEARefinementLoopProgram.loop, indexedBudget, List.map_nil, List.sum_nil, Nat.add_zero, le_refl]
  | cons index rest ih =>
      obtain ⟨step, previous, accessed, found, same⟩ := SEARefinementState.aligned_slot selected state.observations index
        domain.2.2.1 (valid index List.mem_cons_self)
      have next := head_preserves config (SEAControllerCollectionEntry.root config).value limit (SEAControllerPointEntry.points config limit)
        selected state index spent refinements step previous domain found same
      have nextInvariant := SEARefinementEnvelope.step_invariant config selected (SEAControllerCollectionEntry.root config).value limit
        (SEAControllerPointEntry.points config limit) step state index spent refinements previous invariant domain.2.2.2 found same
      have shape := SEARefinementStepMeaning.run_shape config (SEAControllerCollectionEntry.root config).value limit
        (SEAControllerPointEntry.points config limit) step state index spent refinements previous domain.1 domain.2.2.2 found same
      have paid := refinement_call config selected step state index spent refinements limit previous invariant
        (List.mem_of_getElem? accessed) domain.2.2.2 found same domain.2.1 (by omega) (by simp only [List.length_cons] at refinementRoom; omega)
      have read := SEAUniformAdministration.read_complete_cost selected index selected.length
        (Nat.le_of_lt (List.getElem?_eq_some_iff.mp accessed).1) (Nat.le_refl _)
      have unitPaid : SEARefinementSlotWork.readCost index selected.length+
          (SEARefinementStepProgram.run config (SEAControllerCollectionEntry.root config).value limit
            (SEAControllerPointEntry.points config limit) step state index spent refinements).work+
          (SEARefinementStepProgram.run config (SEAControllerCollectionEntry.root config).value limit
            (SEAControllerPointEntry.points config limit) step state index spent refinements).retained+6 ≤ unit config selected limit step := by
        unfold unit
        omega
      have nextReady := SEARefinementState.ready_preserved state index previous (residue config step) found domain.2.1
      have counter := SEAControllerCollectionCallWork.resolve_counter_bound config (SEAControllerCollectionEntry.root config).value limit
        (SEAControllerPointEntry.points config limit) _ nextReady
      have pointCap := Nat.mul_le_mul_right limit (SEAControllerPointEntry.count_bound config limit)
      have matchingStep : (SEARefinementStepProgram.run config (SEAControllerCollectionEntry.root config).value limit
          (SEAControllerPointEntry.points config limit) step state index spent refinements).matchingWork ≤
          spent+SEAUniformAdministration.matchCap (p := p) limit := by
        rw [shape.2.2.2.2]
        unfold SEAUniformAdministration.matchCap
        omega
      have nextRoom : (SEARefinementStepProgram.run config (SEAControllerCollectionEntry.root config).value limit
          (SEAControllerPointEntry.points config limit) step state index spent refinements).matchingWork+
          rest.length*SEAUniformAdministration.matchCap (p := p) limit ≤ SEAUniformAdministration.counterCap selected limit := by
        simp only [List.length_cons, Nat.add_mul, Nat.one_mul] at room
        omega
      have nextRefinements : (SEARefinementStepProgram.run config (SEAControllerCollectionEntry.root config).value limit
          (SEAControllerPointEntry.points config limit) step state index spent refinements).refinements+rest.length ≤ selected.length := by
        rw [shape.2.1]
        simp only [List.length_cons] at refinementRoom
        omega
      have tailValid : ∀ other ∈ rest, other < (SEARefinementStepProgram.run config (SEAControllerCollectionEntry.root config).value limit
          (SEAControllerPointEntry.points config limit) step state index spent refinements).state.observations.length := by
        intro other member
        rw [next.2]
        exact valid other (List.mem_cons_of_mem _ member)
      have later := ih (SEARefinementStepProgram.run config (SEAControllerCollectionEntry.root config).value limit
          (SEAControllerPointEntry.points config limit) step state index spent refinements).state
        (SEARefinementStepProgram.run config (SEAControllerCollectionEntry.root config).value limit
          (SEAControllerPointEntry.points config limit) step state index spent refinements).matchingWork
        (SEARefinementStepProgram.run config (SEAControllerCollectionEntry.root config).value limit
          (SEAControllerPointEntry.points config limit) step state index spent refinements).refinements
        next.1 nextInvariant tailValid nextRoom nextRefinements
      have chosen := at_found selected (unit config selected limit) index step accessed
      simp only [SEARefinementLoopProgram.loop, accessed]
      split <;> dsimp only <;> simp only [indexedBudget, List.map_cons, List.sum_cons, chosen] at later ⊢ <;> omega

theorem start_complete_cost (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat) (state : State) (spent : Nat)
    (domain : Domain config selected state) (invariant : Invariant config selected state)
    (room : spent+selected.length*SEAUniformAdministration.matchCap (p := p) limit ≤ SEAUniformAdministration.counterCap selected limit) :
    (SEARefinementLoopProgram.start config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) selected state spent 0).work+
    (SEARefinementLoopProgram.start config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) selected state spent 0).retained ≤ budget config selected limit := by
  have valid := SEAPendingIndexMeaning.valid_index config.verifyObservations state.observations
  have count := (SEAControllerEnvelopeWidths.pending_bounds config selected state config.verifyObservations invariant).1
  have scaled := Nat.mul_le_mul_right (SEAUniformAdministration.matchCap (p := p) limit) count
  have loop := loop_complete_cost config selected limit state spent 0 _ domain invariant valid (by omega) (by omega)
  have length := congrArg List.length domain.2.2.1
  simp only [List.length_map] at length
  have weighted := selected_sum selected (unit config selected limit)
    (SEAPendingIndexProgram.indices config.verifyObservations state.observations)
    (SEAPendingIndexMeaning.no_duplicate_indices config.verifyObservations state.observations)
    (fun index member => by have bound := valid index member; omega)
  have pending := SEAUniformAdministration.pending_complete_cost config selected state config.verifyObservations invariant
  dsimp only [indexedBudget, SEAPendingIndexProgram.indices] at loop weighted
  dsimp only [SEARefinementLoopProgram.start, budget]
  omega

theorem original_complete_cost (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat)
    (ready : SEAControllerExactCompletion.PrimeReady (SEAControllerObservationDomain.skeleton selected) 1)
    (declined : (SEAControllerCollectionEntry.run config limit selected).result = .ok none) :
    (SEAControllerCompletionProgram.refinement config limit selected).work+
      (SEAControllerCompletionProgram.refinement config limit selected).retained ≤ budget config selected limit := by
  have domain := SEAControllerCompletionMeaning.input_domain config limit selected ready declined
  have invariant := SEAControllerReachedEnvelope.collection_invariant config limit selected
  have counted := (SEAControllerEnvelopeCounters.collection_original config limit selected ready).2.2.2
  have cap : SEAUniformAdministration.counterCap selected limit =
      selected.length*SEAUniformAdministration.matchCap (p := p) limit+selected.length*SEAUniformAdministration.matchCap (p := p) limit := by
    unfold SEAUniformAdministration.counterCap
    ring
  have room : (SEAControllerCollectionEntry.run config limit selected).matchingWork+
      selected.length*SEAUniformAdministration.matchCap (p := p) limit ≤ SEAUniformAdministration.counterCap selected limit := by
    rw [cap]
    unfold SEAUniformAdministration.matchCap
    omega
  exact start_complete_cost config selected limit _ _ domain invariant room

end Cryptopals.SEAControllerRefinementTotalWork
