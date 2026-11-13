import SEAControllerReachedEnvelope
import SEAControllerEnvelopeWidths

set_option autoImplicit false
set_option Elab.async false

/-! Uniform all-outcome call and matching-counter bounds from the original
selected length and public matching limit. Count every declined/discarded
resolve. No successful match, useful point or positive budget is assumed. -/
namespace Cryptopals.SEAControllerEnvelopeCounters

open SEAObservationStepContext SchoofPrimeResidue
open SEAObservationCollectionProgram (State advance)
open SEAControllerCollectionSchedule (Point resolve)
open SEAControllerStateEnvelope SEAControllerExactCompletion

variable {p : Nat} [Fact (Nat.Prime p)]

attribute [local irreducible] advance resolve SEAControllerFinishWork.compute

theorem collection_loop (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (state : State) (spent : Nat) (steps : List (Auxiliary p))
    (sound : SEAObservationCollectionMeaning.StateSound config state)
    (ready : PrimeReady (state.observations ++ SEAControllerObservationDomain.skeleton steps) 1) :
    let result := SEAControllerCollectionSchedule.loop config root limit points state spent steps
    result.visited ≤ steps.length ∧ result.resolveCalls = result.visited ∧ result.exactCalls ≤ result.visited ∧
      spent ≤ result.matchingWork ∧ result.matchingWork ≤ spent+steps.length*(points.length*limit) := by
  induction steps generalizing state spent with
  | nil => simp only [SEAControllerCollectionSchedule.loop, List.length_nil, Nat.zero_mul, Nat.add_zero,
      le_refl, and_self]
  | cons step rest ih =>
      have nextSound := SEAObservationCollectionMeaning.advance_sound config step state sound
      have nextReady := SEAControllerObservationDomain.advance_remaining_ready config step state rest ready
      have prefixReady := SEAControllerObservationDomain.reached_ready (advance config step state).state rest nextReady
      have counter := SEAControllerCollectionCallWork.resolve_counter_bound config root limit points _ prefixReady
      have exactCalls := SEAObservationCollectionProgram.advance_calls_le_one config step state
      have later := ih (advance config step state).state
        (spent+(resolve config root limit points (advance config step state).state).counter) nextSound nextReady
      simp only [SEAControllerCollectionSchedule.loop,
        SEAObservationCollectionTotal.advance_completes config step state, ite_true]
      split
      · simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
        exact ⟨by omega, trivial, exactCalls, by omega, by omega⟩
      · simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
        exact ⟨by omega, trivial, exactCalls, by omega, by omega⟩
      · obtain ⟨visits, resolves, fresh, lower, upper⟩ := later
        simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
        exact ⟨by omega, congrArg (fun value => value+1) resolves, by omega, by omega, by omega⟩

theorem collection_original (config : Configuration p) (limit : Nat) (selected : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton selected) 1) :
    let result := SEAControllerCollectionEntry.run config limit selected
    result.visited ≤ selected.length ∧ result.resolveCalls ≤ selected.length ∧ result.exactCalls ≤ selected.length ∧
      result.matchingWork ≤ selected.length*(min p p.size*limit) := by
  have readyInitial : PrimeReady
      (SEAObservationCollectionProgram.initial.observations ++ SEAControllerObservationDomain.skeleton selected) 1 := by
    simpa only [SEAObservationCollectionProgram.initial, List.nil_append] using ready
  have bounds := collection_loop config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) SEAObservationCollectionProgram.initial 0 selected
    (SEAObservationCollectionMeaning.initial_sound config) readyInitial
  have points := Nat.mul_le_mul_left selected.length
    (Nat.mul_le_mul_right limit (SEAControllerPointEntry.count_bound config limit))
  simp only [Nat.zero_add] at bounds
  simp only [SEAControllerCollectionEntry.run, SEAControllerCollectionSchedule.start]
  exact ⟨bounds.1, bounds.2.1.le.trans bounds.1, bounds.2.2.1.trans bounds.1, bounds.2.2.2.2.trans points⟩

theorem refinement_original (config : Configuration p) (limit : Nat) (selected : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton selected) 1)
    (declined : (SEAControllerCollectionEntry.run config limit selected).result = .ok none) :
    let result := SEAControllerCompletionProgram.refinement config limit selected
    result.refinements ≤ selected.length ∧ result.resolveCalls ≤ selected.length ∧ result.exactCalls ≤ selected.length ∧
      result.matchingWork ≤ (SEAControllerCollectionEntry.run config limit selected).matchingWork+
        selected.length*(min p p.size*limit) := by
  have domain := SEAControllerCompletionMeaning.input_domain config limit selected ready declined
  have valid := SEAPendingIndexMeaning.valid_index config.verifyObservations
    (SEAControllerCollectionEntry.run config limit selected).state.observations
  have count := (SEAControllerEnvelopeWidths.pending_bounds config selected
    (SEAControllerCollectionEntry.run config limit selected).state config.verifyObservations
    (SEAControllerReachedEnvelope.collection_invariant config limit selected)).1
  have visits := SEARefinementLoopMeaning.visited_bound config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) selected (SEAControllerCollectionEntry.run config limit selected).state
    (SEAControllerCollectionEntry.run config limit selected).matchingWork 0
    (SEAPendingIndexProgram.indices config.verifyObservations (SEAControllerCollectionEntry.run config limit selected).state.observations)
  have counts := SEARefinementLoopCounts.exact_counts config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) selected (SEAControllerCollectionEntry.run config limit selected).state
    (SEAControllerCollectionEntry.run config limit selected).matchingWork 0 _ domain valid
  have matching := (SEARefinementLoopCounts.matching_bounds config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) selected (SEAControllerCollectionEntry.run config limit selected).state
    (SEAControllerCollectionEntry.run config limit selected).matchingWork 0 _ domain valid).2
  have scaled := (Nat.mul_le_mul_right ((SEAControllerPointEntry.points config limit).length*limit) count).trans
    (Nat.mul_le_mul_left selected.length (Nat.mul_le_mul_right limit (SEAControllerPointEntry.count_bound config limit)))
  simp only [SEAControllerCompletionProgram.refinement, SEARefinementLoopProgram.start]
  simp only [SEAPendingIndexProgram.indices] at count visits counts matching scaled
  obtain ⟨refinements, resolves, fresh⟩ := counts
  refine ⟨by omega, by omega, ?_, by omega⟩
  split at fresh <;> simp only [Nat.zero_mul, Nat.one_mul] at fresh <;> omega

theorem combined_phase_counters (config : Configuration p) (limit : Nat) (selected : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton selected) 1)
    (declined : (SEAControllerCollectionEntry.run config limit selected).result = .ok none) :
    let first := SEAControllerCollectionEntry.run config limit selected
    let second := SEAControllerCompletionProgram.refinement config limit selected
    first.resolveCalls+second.resolveCalls+1 ≤ 2*selected.length+1 ∧
      first.exactCalls+second.exactCalls ≤ 2*selected.length ∧
      second.matchingWork ≤ 2*selected.length*(min p p.size*limit) := by
  have first := collection_original config limit selected ready
  have second := refinement_original config limit selected ready declined
  refine ⟨by omega, by omega, ?_⟩
  have doubled : 2*selected.length*(min p p.size*limit) =
      selected.length*(min p p.size*limit)+selected.length*(min p p.size*limit) := by ring
  rw [doubled]
  omega

theorem final_verified_counter (config : Configuration p) (root limit : Nat) (points : List (Point config)) (state : State)
    (checked : config.verifyObservations = true) :
    (SEAControllerExactTail.resolved config true root limit points state).counter = 0 := by
  unfold SEAControllerExactTail.resolved SEAResolveProgramWork.compute
  rw [checked]
  simp only [Bool.not_true, Bool.and_false, Bool.false_eq_true, ite_false]
  split
  · rfl
  · split
    · rfl
    · simp

theorem original_trace_bits (config : Configuration p) :
    (trace config).natAbs.size ≤ (2*(SEAControllerCollectionEntry.root config).value+1).size := by
  have interval := SEAControllerCollectionEntry.actual_hasse_interval config
  have casted : ((trace config).natAbs : Int) ≤ ((2*(SEAControllerCollectionEntry.root config).value+1 : Nat) : Int) := by
    simpa only [Int.natCast_natAbs, Nat.cast_add, Nat.cast_mul, Nat.cast_ofNat, Nat.cast_one,
      SEAControllerFinishWork.ceiling] using interval
  have natural : (trace config).natAbs ≤ 2*(SEAControllerCollectionEntry.root config).value+1 := by exact_mod_cast casted
  exact Nat.size_le_size natural

end Cryptopals.SEAControllerEnvelopeCounters
