import SEARefinementResidueWork
import SEARefinementSlotWork
import SEAControllerObservationDomain

set_option autoImplicit false
set_option Elab.async false

/-! Generated domains for each in-place refinement. The immutable selected
auxiliaries identify the same slot as the current observations; replacing
one candidate array preserves every modulus, cache entry and other slot. -/
namespace Cryptopals.SEARefinementState

open SEAObservationStepContext SchoofPrimeResidue SEAObservationCollectionProgram
open SEAObservationCollectionMeaning SEAControllerFallback SEAControllerExactCompletion

variable {p : Nat} [Fact (Nat.Prime p)]

def update (state : State) (index : Nat) (previous : Observation) (value : Int) : State :=
  { state with observations := state.observations.set index (SEARefinementSlotWork.singleton previous value) }

theorem aligned_slot (steps : List (Auxiliary p)) (observations : List Observation) (index : Nat)
    (aligned : observations.map Observation.ell = steps.map (fun step => (step.ell : Int)))
    (within : index < observations.length) :
    ∃ step previous, steps[index]? = some step ∧ observations[index]? = some previous ∧ previous.ell = (step.ell : Int) := by
  have length := congrArg List.length aligned
  simp only [List.length_map] at length
  have auxBound : index < steps.length := by omega
  let step := steps[index]
  let previous := observations[index]
  have foundStep : steps[index]? = some step := List.getElem?_eq_getElem auxBound
  have foundPrevious : observations[index]? = some previous := List.getElem?_eq_getElem within
  have same := congrArg (fun values : List Int => values[index]?) aligned
  simp only [List.getElem?_map, foundStep, foundPrevious, Option.map_some] at same
  exact ⟨step, previous, foundStep, foundPrevious, Option.some.inj same⟩

theorem singleton_sound (config : Configuration p) (step : Auxiliary p) (previous : Observation) (value : Int)
    (old : ObservationSound config previous) (same : previous.ell = (step.ell : Int)) (exactValue : value = residue config step) :
    ObservationSound config (SEARefinementSlotWork.singleton previous value) := by
  refine ⟨old.1, by simp [SEARefinementSlotWork.singleton], by simp [SEARefinementSlotWork.singleton], ?_, ?_, ?_⟩
  · have positive := old.1
    change 1 ≤ previous.ell.toNat
    omega
  · change trace config % previous.ell ∈ [value]
    simp only [List.mem_singleton]
    rw [same, exactValue]
    rfl
  · intro candidate member
    have equal : candidate = value := List.mem_singleton.mp member
    subst candidate
    change 0 ≤ value ∧ value < previous.ell
    rw [same, exactValue]
    exact residue_canonical config step

theorem sound_preserved (config : Configuration p) (step : Auxiliary p) (state : State) (index : Nat)
    (previous : Observation) (value : Int) (sound : StateSound config state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int))
    (exactValue : value = residue config step) : StateSound config (update state index previous value) := by
  have next := singleton_sound config step previous value (sound.1 previous (List.mem_of_getElem? found)) same exactValue
  refine ⟨SEARefinementSlotWork.predicate_preserved (ObservationSound config) index value state.observations previous sound.1 next,
    sound.2.1, sound.2.2.1, sound.2.2.2.1, ?_⟩
  simpa only [update, List.length_set] using sound.2.2.2.2

theorem covers_preserved (state : State) (index : Nat) (previous : Observation) (value : Int)
    (covers : Covers state) (found : state.observations[index]? = some previous) :
    Covers (update state index previous value) := by
  intro item member
  rcases List.mem_or_eq_of_mem_set member with old | same
  · exact covers item old
  · subst item
    exact covers previous (List.mem_of_getElem? found)

theorem moduli_preserved (state : State) (index : Nat) (previous : Observation) (value : Int)
    (found : state.observations[index]? = some previous) :
    (update state index previous value).observations.map Observation.ell = state.observations.map Observation.ell :=
  SEARefinementSlotWork.moduli_preserved index value state.observations previous found

theorem ready_preserved (state : State) (index : Nat) (previous : Observation) (value : Int)
    (found : state.observations[index]? = some previous) (ready : PrimeReady state.observations 1) :
    PrimeReady (update state index previous value).observations 1 :=
  SEAControllerObservations59.ready_from_same_ells state.observations _ 1 ready
    (moduli_preserved state index previous value found).symm

theorem residue_complete (config : Configuration p) (step : Auxiliary p) (state : State) (index : Nat) (previous : Observation)
    (sound : StateSound config state) (covered : config.verifyObservations = true → Covers state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int)) :
    ∃ value, (SEARefinementResidueWork.compute config step state.cache).result = some value ∧ value = residue config step := by
  have present : config.verifyObservations = true → step.ell ∈ SEAObservationCacheWork.keys state.cache := by
    intro checked
    have member := covered checked previous (List.mem_of_getElem? found)
    simpa only [same, Int.toNat_natCast] using member
  have safe := SEARefinementResidueWork.no_missing config step state.cache present
  cases returned : (SEARefinementResidueWork.compute config step state.cache).result with
  | none => exact False.elim (safe returned)
  | some value =>
      exact ⟨value, rfl, SEARefinementResidueWork.returned_exact config step state.cache
        (fun entry member => (sound.2.1 entry member).2) value returned⟩

end Cryptopals.SEARefinementState
