import SEAUniformResolvePrices
import SEAUniformAdministration
import SEARefinementEnvelope
import SEAControllerExactTail

set_option autoImplicit false
set_option Elab.async false

/-! Uniform prices for every actual controller call, in the original
configuration, selected auxiliaries and public limit. Generated states
carry proved invariants; their sizes/values are not price parameters.
Whole-loop accumulation and once-only entry belong to R7.4c. -/
namespace Cryptopals.SEAUniformControllerCalls

open SEAObservationStepContext SchoofPrimeResidue
open SEAObservationCollectionProgram (State advance)
open SEAControllerStateEnvelope SEAControllerExactCompletion

variable {p : Nat} [Fact (Nat.Prime p)]

def resolvePrice (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat) : Nat :=
  SEAUniformResolvePrices.price p selected.length (SEAObservationCollectionWork.maximum selected)
    (2*(SEAControllerCollectionEntry.root config).value+2) limit (min p p.size)

def finishPrice (config : Configuration p) (selected : List (Auxiliary p)) : Nat :=
  SEAUniformFinishPrices.finishPrice p (SEAControllerCollectionEntry.root config).value selected.length
    (SEAObservationCollectionWork.maximum selected) (2*(SEAControllerCollectionEntry.root config).value+1).size

noncomputable def transitionPrice (config : Configuration p) (selected : List (Auxiliary p)) (step : Auxiliary p) (limit : Nat) : Nat :=
  SEAObservationCollectionWork.advanceBudget config step (SEAObservationCollectionWork.bits selected) selected.length+
    resolvePrice config selected limit+SEAUniformAdministration.counterPrice selected limit+6

noncomputable def refinementPrice (config : Configuration p) (selected : List (Auxiliary p)) (step : Auxiliary p) (limit : Nat) : Nat :=
  SEAUniformAdministration.residuePrice config selected step+SEAUniformAdministration.readPrice selected+
    SEAUniformAdministration.slotPrice selected+SEAUniformAdministration.refinementCounterPrice selected+
    resolvePrice config selected limit+SEAUniformAdministration.counterPrice selected limit+finishPrice config selected+16

def tailPrice (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat) : Nat :=
  resolvePrice config selected limit+finishPrice config selected+3

theorem resolve_call (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat) (state : State) (certified : Bool)
    (invariant : Invariant config selected state) (ready : PrimeReady state.observations 1) :
    (SEAControllerExactTail.resolved config certified (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) state).work ≤ resolvePrice config selected limit := by
  have coefficients := SEAGroupEntryWork.canonical config.csharp p config.a config.b (Fact.out : Nat.Prime p).pos
  exact SEAUniformResolvePrices.complete_cost config.csharp config.verifyObservations certified p
    (SEAGroupEntryWork.compute config.csharp p config.a config.b).a
    (SEAGroupEntryWork.compute config.csharp p config.a config.b).b coefficients.1 coefficients.2
    (SEAControllerPointEntry.points config limit) state.observations (2*(SEAControllerCollectionEntry.root config).value+2)
    limit selected.length (SEAObservationCollectionWork.maximum selected) (min p p.size)
    (SEAUniformRows.from_envelope config selected state invariant) (SEAControllerPointEntry.count_bound config limit) ready
    (SEAControllerObservationDomain.sound_nonempty config state invariant.sound)

theorem collection_resolve_call (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat) (state : State)
    (invariant : Invariant config selected state) (ready : PrimeReady state.observations 1) :
    (SEAControllerCollectionSchedule.resolve config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) state).work ≤ resolvePrice config selected limit :=
  resolve_call config selected limit state false invariant ready

theorem finish_call (config : Configuration p) (selected : List (Auxiliary p)) (state : State)
    (invariant : Invariant config selected state) :
    (SEAControllerFinishWork.compute config.csharp p (SEAControllerCollectionEntry.root config).value
      (trace config) state.observations).work ≤ finishPrice config selected :=
  SEAUniformFinishPrices.finish_complete_cost config.csharp p (SEAControllerCollectionEntry.root config).value
    selected.length (SEAObservationCollectionWork.maximum selected) (2*(SEAControllerCollectionEntry.root config).value+1).size
    (trace config) state.observations (SEAUniformRows.from_envelope config selected state invariant)
    (SEAControllerEnvelopeCounters.original_trace_bits config)
    (SEAControllerObservationDomain.sound_positive config state invariant.sound)

theorem transition_prefix_cost (config : Configuration p) (selected : List (Auxiliary p)) (step : Auxiliary p)
    (state : State) (limit spent : Nat) (invariant : Invariant config selected state) (member : step ∈ selected)
    (nextInvariant : Invariant config selected (advance config step state).state)
    (ready : PrimeReady (advance config step state).state.observations 1)
    (spentBound : spent ≤ SEAUniformAdministration.counterCap selected limit) :
    SEAControllerCollectionSchedule.prefixWork (advance config step state)
      (SEAControllerCollectionSchedule.resolve config (SEAControllerCollectionEntry.root config).value limit
        (SEAControllerPointEntry.points config limit) (advance config step state).state) spent+
      (advance config step state).retained ≤ transitionPrice config selected step limit := by
  have first := SEAUniformAdministration.advance_complete_cost config selected state step invariant member
  have resolved := collection_resolve_call config selected limit (advance config step state).state nextInvariant ready
  have counted := SEAControllerCollectionCallWork.resolve_counter_bound config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) (advance config step state).state ready
  have increment := (SEAControllerCollectionCallWork.increment_complete_cost spent _
    ((SEAControllerPointEntry.points config limit).length*limit) counted).trans
    (SEAUniformAdministration.matching_increment_budget config selected limit spent spentBound)
  unfold SEAControllerCollectionSchedule.prefixWork transitionPrice
  omega

attribute [local irreducible] SEARefinementResidueWork.compute SEARefinementSlotWork.compute
  SEAControllerCollectionSchedule.resolve SEAControllerFinishWork.compute

theorem refinement_call (config : Configuration p) (selected : List (Auxiliary p)) (step : Auxiliary p) (state : State)
    (index spent refinements limit : Nat) (previous : SEAControllerFallback.Observation)
    (invariant : Invariant config selected state) (member : step ∈ selected)
    (covered : config.verifyObservations = true → SEAObservationCollectionMeaning.Covers state)
    (found : state.observations[index]? = some previous) (same : previous.ell = (step.ell : Int))
    (ready : PrimeReady state.observations 1) (spentBound : spent ≤ SEAUniformAdministration.counterCap selected limit)
    (refinementBound : refinements ≤ selected.length) :
    (SEARefinementStepProgram.run config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) step state index spent refinements).work+
    (SEARefinementStepProgram.run config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) step state index spent refinements).retained ≤ refinementPrice config selected step limit := by
  obtain ⟨value, supplied, exactValue⟩ := SEARefinementState.residue_complete config step state index previous invariant.sound covered found same
  rw [exactValue] at supplied
  have within : index ≤ selected.length := (Nat.le_of_lt (List.getElem?_eq_some_iff.mp found).1).trans
    (SEAControllerStateEnvelope.observation_length config selected state invariant)
  have valueBits := (residue_bits config step).trans (Nat.size_le_size (SEAObservationCollectionWork.selected_bound selected step member))
  have fresh := (SEARefinementResidueWork.complete_cost config step state.cache).trans
    (SEAUniformAdministration.residue_budget config selected state step invariant member)
  have copied := (SEARefinementStepWork.slot_complete_cost index (residue config step) state.observations
    (SEAObservationCollectionWork.maximum selected).size valueBits).trans
    (SEAUniformAdministration.slot_budget config selected state index invariant within)
  have read := SEAUniformAdministration.read_complete_cost selected index state.observations.length within
    (SEAControllerStateEnvelope.observation_length config selected state invariant)
  have refined := SEAUniformAdministration.refinement_increment_cost selected refinements refinementBound
  have next := SEARefinementEnvelope.update_invariant config selected state step index previous invariant found same
  have nextReady := SEARefinementState.ready_preserved state index previous (residue config step) found ready
  have resolved := collection_resolve_call config selected limit _ next nextReady
  have counted := SEAControllerCollectionCallWork.resolve_counter_bound config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) _ nextReady
  have increment := (SEAControllerCollectionCallWork.increment_complete_cost spent _
    ((SEAControllerPointEntry.points config limit).length*limit) counted).trans
    (SEAUniformAdministration.matching_increment_budget config selected limit spent spentBound)
  have finished := finish_call config selected _ next
  dsimp only [SEARefinementState.update] at resolved increment finished
  simp only [SEARefinementStepProgram.run, supplied,
    SEARefinementSlotWork.source_result index (residue config step) state.observations previous found]
  split
  · dsimp only [refinementPrice]
    omega
  · dsimp only [refinementPrice]
    omega
  · rename_i selectedTrace matched
    have actual := SEAControllerCollectionMeaning.resolve_selected_actual config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) _ next.sound nextReady (SEAControllerCollectionEntry.actual_hasse_interval config) selectedTrace matched
    rw [actual]
    dsimp only [refinementPrice]
    omega

theorem final_tail_cost (config : Configuration p) (selected : List (Auxiliary p)) (state : State) (limit : Nat)
    (invariant : Invariant config selected state) (ready : PrimeReady state.observations 1)
    (one : ∀ item ∈ state.observations, item.candidates.length=1)
    (wide : 2*(2*(SEAControllerCollectionEntry.root config).value+2) < SEAControllerPrimePartition59.product state.observations) :
    (SEAControllerExactTail.compute config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) state).work ≤ tailPrice config selected limit := by
  have selectedTrace := SEAControllerExactTail.singleton_resolve config true (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) state invariant.sound ready one wide
    (SEAControllerCollectionEntry.actual_hasse_interval config) (Or.inr rfl)
  have resolved := resolve_call config selected limit state true invariant ready
  have finished := finish_call config selected state invariant
  simp only [SEAControllerExactTail.compute, selectedTrace]
  unfold tailPrice
  omega

end Cryptopals.SEAUniformControllerCalls
