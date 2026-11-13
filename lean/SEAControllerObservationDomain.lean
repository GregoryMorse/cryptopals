import SEAObservationCollectionTotal
import SEAControllerObservations59
import SEAMatchRestrictionWork

set_option autoImplicit false
set_option Elab.async false

/-! Resolve/finish domains derived from the generated collector state.
The remaining selected-prefix readiness premise is exactly the R8 boundary;
candidate contents and successful observation transcripts are not supplied. -/
namespace Cryptopals.SEAControllerObservationDomain

open SEAObservationStepContext SEAObservationCollectionProgram SEAObservationCollectionMeaning
open SEAControllerFallback SEAControllerExactCompletion SchoofPrimeResidue

variable {p : Nat} [Fact (Nat.Prime p)]

def skeleton (steps : List (Auxiliary p)) : List Observation :=
  steps.map (fun step => ⟨step.ell, []⟩)

theorem skeleton_moduli (steps : List (Auxiliary p)) :
    (skeleton steps).map Observation.ell = steps.map (fun step => (step.ell : Int)) := by
  simp only [skeleton, List.map_map, Function.comp_def]

theorem sound_positive (config : Configuration p) (state : State) (sound : StateSound config state) :
    ∀ item ∈ state.observations, 0 < item.ell :=
  fun item member => (sound.1 item member).1

theorem sound_nonempty (config : Configuration p) (state : State) (sound : StateSound config state) :
    ∀ item ∈ state.observations, 1 ≤ item.candidates.length := by
  intro item member
  have nonempty := (sound.1 item member).2.1
  exact List.length_pos_iff.mpr nonempty

theorem sound_canonical (config : Configuration p) (state : State) (sound : StateSound config state) :
    SEAMatchRestrictionWork.Canonical state.observations :=
  fun item member => (sound.1 item member).2.2.2.2.2

theorem sound_literal_checks (config : Configuration p) (state : State) (sound : StateSound config state) :
    SEAMatchRestrictionWork.Checks (trace config) state.observations := by
  rw [SEAMatchRestrictionWork.checks_all]
  exact fun item member => (sound.1 item member).2.2.2.2.1

theorem sound_retains (config : Configuration p) (state : State) (sound : StateSound config state) :
    ∀ item ∈ state.observations, Retains (trace config) item := by
  intro item member
  obtain ⟨_, nonempty, _, _, retained, _⟩ := sound.1 item member
  exact ⟨nonempty, List.mem_map.mpr ⟨trace config % item.ell, retained, Int.emod_emod _ _⟩⟩

theorem collected_ready (config : Configuration p) (steps : List (Auxiliary p))
    (ready : PrimeReady (skeleton steps) 1) :
    PrimeReady (collect config steps).state.observations 1 := by
  apply SEAControllerObservations59.ready_from_same_ells (skeleton steps) _ 1 ready
  rw [skeleton_moduli, SEAObservationCollectionTotal.collected_moduli]

theorem reached_ready (state : State) (steps : List (Auxiliary p))
    (ready : PrimeReady (state.observations ++ skeleton steps) 1) : PrimeReady state.observations 1 :=
  ((SEAControllerPrimePartition59.ready_append state.observations (skeleton steps) 1).mp ready).1

theorem advance_remaining_ready (config : Configuration p) (step : Auxiliary p) (state : State) (rest : List (Auxiliary p))
    (ready : PrimeReady (state.observations ++ skeleton (step :: rest)) 1) :
    PrimeReady ((advance config step state).state.observations ++ skeleton rest) 1 := by
  obtain ⟨observed, good, appended⟩ := SEAObservationCollectionTotal.advance_appends config step state
  apply SEAControllerObservations59.ready_from_same_ells (state.observations ++ skeleton (step :: rest)) _ 1 ready
  rw [appended]
  simp only [skeleton, List.map_cons, List.map_append, List.append_assoc,
    List.singleton_append, good.1]

end Cryptopals.SEAControllerObservationDomain
