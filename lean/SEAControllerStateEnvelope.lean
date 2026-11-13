import SEAObservationCollectionWork
import SEAControllerObservationDomain

set_option autoImplicit false
set_option Elab.async false

/-! A uniform state domain indexed by the original selected auxiliaries.
The prefix field is actual modulus provenance, not an observed length.
Collection derives every field from its empty entry; refinement later
preserves them. Retained storage and ordinary-witness keys are included. -/
namespace Cryptopals.SEAControllerStateEnvelope

open SEAObservationStepContext SchoofPrimeResidue SEAObservationCollectionProgram
open SEAObservationCollectionMeaning

variable {p : Nat} [Fact (Nat.Prime p)]

def OrdinaryBound (maximum : Nat) (ordinary : Option SEAObservationOrdinaryWork.Witness) : Prop :=
  ∀ witness, ordinary = some witness → witness.1 ≤ maximum

structure Invariant (config : Configuration p) (selected : List (Auxiliary p)) (state : State) : Prop where
  sound : StateSound config state
  moduliPrefix : state.observations.map SEAControllerFallback.Observation.ell <+:
    selected.map (fun step => (step.ell : Int))
  storage : SEAObservationCollectionWork.Bounded (SEAObservationCollectionWork.maximum selected) state
  ordinary : OrdinaryBound (SEAObservationCollectionWork.maximum selected) state.ordinary

attribute [local irreducible] SEAObservationStepProgram.compute

theorem ordinary_preserved (maximum ell : Nat) (old : Option SEAObservationOrdinaryWork.Witness)
    (candidates : List Int) (bounded : OrdinaryBound maximum old) (within : ell ≤ maximum) :
    OrdinaryBound maximum (SEAObservationOrdinaryWork.compute old ell candidates).value := by
  intro witness returned
  cases old with
  | some previous =>
      have same : previous = witness := Option.some.inj returned
      rw [← same]
      exact bounded previous rfl
  | none =>
      have same := (SEAObservationOrdinaryWork.first_witness ell candidates witness returned).2.1
      simpa only [same] using within

theorem advance_ordinary (config : Configuration p) (step : Auxiliary p) (state : State) (maximum : Nat)
    (bounded : OrdinaryBound maximum state.ordinary) (within : step.ell ≤ maximum) :
    OrdinaryBound maximum (advance config step state).state.ordinary := by
  unfold advance
  dsimp only
  split
  · exact bounded
  · exact ordinary_preserved maximum step.ell state.ordinary _ bounded within

theorem loop_storage (config : Configuration p) (state : State) (steps : List (Auxiliary p)) (maximum : Nat)
    (selected : ∀ step ∈ steps, step.ell ≤ maximum)
    (bounded : SEAObservationCollectionWork.Bounded maximum state)
    (ordinary : OrdinaryBound maximum state.ordinary) :
    SEAObservationCollectionWork.Bounded maximum (loop config state steps).state ∧
      OrdinaryBound maximum (loop config state steps).state.ordinary ∧
      (loop config state steps).state.observations.length ≤ state.observations.length+steps.length := by
  induction steps generalizing state with
  | nil => exact ⟨bounded, ordinary, by simp only [loop, List.length_nil, Nat.add_zero, le_refl]⟩
  | cons step rest ih =>
      have within := selected step List.mem_cons_self
      have next := SEAObservationCollectionWork.advance_bounded config step state maximum within bounded
      have nextOrdinary := advance_ordinary config step state maximum ordinary within
      have length := SEAObservationCollectionWork.advance_length config step state
      have later := ih (advance config step state).state (fun item member => selected item (List.mem_cons_of_mem _ member)) next nextOrdinary
      simp only [loop]
      split
      · exact ⟨later.1, later.2.1, by simp only [List.length_cons]; omega⟩
      · exact ⟨next, nextOrdinary, by simp only [List.length_cons]; omega⟩

theorem collect_invariant (config : Configuration p) (selected reached : List (Auxiliary p))
    (reachedPrefix : reached <+: selected) : Invariant config selected (collect config reached).state := by
  have within : ∀ step ∈ reached, step.ell ≤ SEAObservationCollectionWork.maximum selected := by
    intro step member
    obtain ⟨tail, same⟩ := reachedPrefix
    apply SEAObservationCollectionWork.selected_bound selected step
    rw [← same]
    exact List.mem_append_left _ member
  have initialOrdinary : OrdinaryBound (SEAObservationCollectionWork.maximum selected) initial.ordinary := by
    intro witness returned
    cases returned
  have storage := loop_storage config initial reached (SEAObservationCollectionWork.maximum selected) within
    (by simp [SEAObservationCollectionWork.Bounded, initial]) initialOrdinary
  refine ⟨collect_sound config reached, ?_, storage.1, storage.2.1⟩
  rw [SEAObservationCollectionTotal.collected_moduli]
  obtain ⟨tail, same⟩ := reachedPrefix
  refine ⟨tail.map (fun step => (step.ell : Int)), ?_⟩
  rw [← List.map_append, same]

theorem maximum_positive (selected : List (Auxiliary p)) : 1 ≤ SEAObservationCollectionWork.maximum selected := by
  induction selected with
  | nil => exact Nat.le_refl 1
  | cons step rest ih => exact ih.trans (Nat.le_max_right _ _)

theorem observation_length (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) : state.observations.length ≤ selected.length := by
  obtain ⟨tail, same⟩ := invariant.moduliPrefix
  have length := congrArg List.length same
  simp only [List.length_append, List.length_map] at length
  omega

theorem observation_modulus (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) (item : SEAControllerFallback.Observation) (member : item ∈ state.observations) :
    item.ell.toNat ≤ SEAObservationCollectionWork.maximum selected := by
  have present : item.ell ∈ selected.map (fun step => (step.ell : Int)) := by
    obtain ⟨tail, same⟩ := invariant.moduliPrefix
    rw [← same]
    exact List.mem_append_left _ (List.mem_map.mpr ⟨item, member, rfl⟩)
  obtain ⟨step, chosen, same⟩ := List.mem_map.mp present
  rw [← same, Int.toNat_natCast]
  exact SEAObservationCollectionWork.selected_bound selected step chosen

end Cryptopals.SEAControllerStateEnvelope
