import SEARefinementUnvisited

set_option autoImplicit false
set_option Elab.async false

/-! A finite cover of all remaining ambiguous slots. Each actual update
removes its head from that cover; a declined full traversal has empty
cover. Nonempty generated arrays are therefore all singleton, without
assuming a successful matching attempt or an ideal refinement transcript. -/
namespace Cryptopals.SEARefinementAmbiguity

open SEAObservationStepContext SchoofPrimeResidue SEARefinementLoopProgram SEARefinementLoopMeaning
open SEAObservationCollectionProgram (State)
open SEAControllerCollectionSchedule (Point)
open SEAControllerFallback SEAControllerPrimePartition59

variable {p : Nat} [Fact (Nat.Prime p)]

def Covered (state : State) (pending : List Nat) : Prop :=
  ∀ index previous, state.observations[index]? = some previous → 1 < previous.candidates.length → index ∈ pending

attribute [local irreducible] SEARefinementStepProgram.run

theorem computed_cover (config : Configuration p) (state : State) :
    Covered state (SEAPendingIndexProgram.indices config.verifyObservations state.observations) := by
  intro index previous found multiple
  exact (SEAPendingIndexMeaning.pending_iff config.verifyObservations state.observations index).mpr ⟨previous, found, multiple⟩

theorem update_cover (state : State) (head : Nat) (old : Observation) (value : Int) (rest : List Nat)
    (found : state.observations[head]? = some old) (covered : Covered state (head :: rest)) :
    Covered (SEARefinementState.update state head old value) rest := by
  intro index previous atIndex multiple
  by_cases same : head = index
  · subst index
    have within := (List.getElem?_eq_some_iff.mp found).1
    have current := SEARefinementSlotWork.updated_slot head value state.observations old within
    have equal := Option.some.inj (current.symm.trans atIndex)
    rw [← equal] at multiple
    simp only [SEARefinementSlotWork.singleton, List.length_singleton] at multiple
    omega
  · have original : state.observations[index]? = some previous := by
      simpa only [SEARefinementState.update,
        SEARefinementSlotWork.untouched_slot head index value state.observations old same] using atIndex
    exact (List.mem_cons.mp (covered index previous original multiple)).resolve_left (Ne.symm same)

theorem declined_cover (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (pending : List Nat)
    (domain : Domain config steps state) (valid : ∀ index ∈ pending, index < state.observations.length)
    (covered : Covered state pending)
    (returned : (loop config root limit points steps state spent refinements pending).result = .ok none) :
    Covered (loop config root limit points steps state spent refinements pending).state [] := by
  induction pending generalizing state spent refinements with
  | nil => exact covered
  | cons index rest ih =>
      obtain ⟨step, previous, selected, found, same⟩ := SEARefinementState.aligned_slot steps state.observations index domain.2.2.1 (valid index List.mem_cons_self)
      have next := head_preserves config root limit points steps state index spent refinements step previous domain found same
      have shape := SEARefinementStepMeaning.run_shape config root limit points step state index spent refinements previous domain.1 domain.2.2.2 found same
      have nextCovered : Covered (SEARefinementStepProgram.run config root limit points step state index spent refinements).state rest := by
        rw [shape.1]
        exact update_cover state index previous (residue config step) rest found covered
      have tailValid : ∀ other ∈ rest, other < (SEARefinementStepProgram.run config root limit points step state index spent refinements).state.observations.length := by
        intro other member
        rw [next.2]
        exact valid other (List.mem_cons_of_mem _ member)
      simp only [loop, selected] at returned ⊢
      split at returned
      · cases returned
      · cases returned
      · exact ih _ _ _ next.1 tailValid nextCovered returned

theorem empty_cover_singletons (config : Configuration p) (state : State)
    (sound : SEAObservationCollectionMeaning.StateSound config state) (covered : Covered state []) :
    ∀ item ∈ state.observations, item.candidates.length = 1 := by
  intro item member
  obtain ⟨index, found⟩ := List.mem_iff_getElem?.mp member
  have noMultiple : ¬ 1 < item.candidates.length := by
    intro multiple
    have impossible := covered index item found multiple
    cases impossible
  have nonempty := (sound.1 item member).2.1
  have positive := List.length_pos_iff.mpr nonempty
  omega

theorem start_singletons (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (domain : Domain config steps state)
    (returned : (start config root limit points steps state spent refinements).result = .ok none) :
    ∀ item ∈ (start config root limit points steps state spent refinements).state.observations, item.candidates.length = 1 := by
  have valid := SEAPendingIndexMeaning.valid_index config.verifyObservations state.observations
  have finalDomain := domain_preserved config root limit points steps state spent refinements _ domain valid
  have finalCover := declined_cover config root limit points steps state spent refinements _ domain valid (computed_cover config state) returned
  exact empty_cover_singletons config _ finalDomain.1 finalCover

theorem product_preserved (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (steps : List (Auxiliary p)) (state : State) (spent refinements : Nat) (domain : Domain config steps state) :
    product (start config root limit points steps state spent refinements).state.observations = product state.observations := by
  have finalDomain := domain_preserved config root limit points steps state spent refinements _ domain
    (SEAPendingIndexMeaning.valid_index config.verifyObservations state.observations)
  have same := finalDomain.2.2.1.trans domain.2.2.1.symm
  have casted := congrArg (List.map Int.toNat) same
  simpa only [start, SEAPendingIndexProgram.indices, product, List.map_map, Function.comp_def] using congrArg List.prod casted

end Cryptopals.SEARefinementAmbiguity
