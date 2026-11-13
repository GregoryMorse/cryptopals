import SEAUniformControllerCalls

set_option autoImplicit false
set_option Elab.async false

/-! Remaining-source provenance for the collection cost induction.
Current observation moduli followed by unvisited auxiliaries equal the
original selected sequence. Every next-state domain is derived at the
actual advance, rather than supplied as a successful transcript. -/
namespace Cryptopals.SEAControllerCollectionDomain

open SEAObservationStepContext SchoofPrimeResidue SEAObservationCollectionProgram
open SEAControllerStateEnvelope SEAControllerExactCompletion

variable {p : Nat} [Fact (Nat.Prime p)]

structure Domain (config : Configuration p) (selected : List (Auxiliary p)) (state : State) (remaining : List (Auxiliary p)) : Prop where
  invariant : Invariant config selected state
  ready : PrimeReady (state.observations ++ SEAControllerObservationDomain.skeleton remaining) 1
  moduli : state.observations.map SEAControllerFallback.Observation.ell ++ remaining.map (fun step => (step.ell : Int)) =
    selected.map (fun step => (step.ell : Int))
  members : ∀ step ∈ remaining, step ∈ selected

theorem initial_domain (config : Configuration p) (selected : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton selected) 1) : Domain config selected initial selected := by
  have invariant := collect_invariant config selected [] ⟨selected, rfl⟩
  exact ⟨invariant, by simpa only [initial, List.nil_append] using ready,
    by simp only [initial, List.map_nil, List.nil_append], fun _ member => member⟩

theorem length_eq (config : Configuration p) (selected remaining : List (Auxiliary p)) (state : State)
    (domain : Domain config selected state remaining) : state.observations.length+remaining.length = selected.length := by
  have counted := congrArg List.length domain.moduli
  simpa only [List.length_map, List.length_append] using counted

theorem advance_domain (config : Configuration p) (selected : List (Auxiliary p)) (state : State) (step : Auxiliary p)
    (rest : List (Auxiliary p)) (domain : Domain config selected state (step :: rest)) :
    Domain config selected (advance config step state).state rest := by
  have completed := SEAObservationCollectionTotal.advance_completes config step state
  have appended := SEAObservationCollectionMeaning.advance_moduli config step state completed
  have aligned : (advance config step state).state.observations.map SEAControllerFallback.Observation.ell ++
      rest.map (fun step => (step.ell : Int)) = selected.map (fun step => (step.ell : Int)) := by
    rw [appended]
    simpa only [List.map_cons, List.append_assoc, List.singleton_append] using domain.moduli
  have within := SEAObservationCollectionWork.selected_bound selected step (domain.members step List.mem_cons_self)
  exact ⟨⟨SEAObservationCollectionMeaning.advance_sound config step state domain.invariant.sound,
      ⟨rest.map (fun step => (step.ell : Int)), aligned⟩,
      SEAObservationCollectionWork.advance_bounded config step state _ within domain.invariant.storage,
      advance_ordinary config step state _ domain.invariant.ordinary within⟩,
    SEAControllerObservationDomain.advance_remaining_ready config step state rest domain.ready, aligned,
    fun item member => domain.members item (List.mem_cons_of_mem _ member)⟩

end Cryptopals.SEAControllerCollectionDomain
