import SEAObservationFastSafety
import SEAObservationCollectionMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Totality of the actual generated collector under both verification
policies. Unchecked fast errors are excluded by the original mathematical
entry and auxiliary domains, not by assuming a successful transcript. -/
namespace Cryptopals.SEAObservationCollectionTotal

open SEAObservationStepContext SEAObservationCollectionProgram SchoofPrimeResidue

variable {p : Nat} [Fact (Nat.Prime p)]

attribute [local irreducible] SEAObservationStepContext.fast SEAObservationStepContext.exact

theorem step_completes (config : Configuration p) (step : Auxiliary p) (ordinary : Bool) :
    ∃ observed, (SEAObservationStepProgram.compute config step ordinary).result = some observed ∧
      SEAObservationStepMeaning.Good config step observed := by
  have safe := SEAObservationFastSafety.fast_no_error config step ordinary
  have defined : (SEAObservationStepProgram.compute config step ordinary).result ≠ none := by
    unfold SEAObservationStepProgram.compute
    dsimp only
    split
    · exact False.elim (safe (by assumption))
    · rw [SEAObservationStepMeaning.with_exact_result]
      exact Option.some_ne_none _
    · split
      · rw [SEAObservationStepMeaning.with_exact_result]
        exact Option.some_ne_none _
      · simp
  cases found : (SEAObservationStepProgram.compute config step ordinary).result with
  | none => exact False.elim (defined found)
  | some observed => exact ⟨observed, rfl, SEAObservationStepMeaning.returned_good config step ordinary observed found⟩

theorem advance_completes (config : Configuration p) (step : Auxiliary p) (state : State) :
    (advance config step state).completed = true := by
  obtain ⟨observed, returned, _⟩ := step_completes config step state.ordinary.isSome
  simp only [advance, returned]

theorem advance_appends (config : Configuration p) (step : Auxiliary p) (state : State) :
    ∃ observed, SEAObservationStepMeaning.Good config step observed ∧
      (advance config step state).state.observations = state.observations ++ [observed] := by
  obtain ⟨observed, returned, good⟩ := step_completes config step state.ordinary.isSome
  refine ⟨observed, good, ?_⟩
  simp only [advance, returned]

theorem loop_completes (config : Configuration p) (state : State) (steps : List (Auxiliary p)) :
    (loop config state steps).completed = true := by
  induction steps generalizing state with
  | nil => rfl
  | cons step rest ih =>
      simp only [loop, advance_completes config step state, ite_true]
      exact ih _

theorem collected_moduli (config : Configuration p) (steps : List (Auxiliary p)) :
    ((collect config steps).state.observations.map (fun observed => observed.ell)) =
      steps.map (fun step => (step.ell : Int)) := by
  simpa only [collect, initial, List.map_nil, List.nil_append] using
    SEAObservationCollectionMeaning.completed_moduli config initial steps (loop_completes config initial steps)

theorem collector_total (config : Configuration p) (steps : List (Auxiliary p)) :
    (collect config steps).completed = true ∧
      SEAObservationCollectionMeaning.StateSound config (collect config steps).state ∧
      (collect config steps).exactCalls ≤ steps.length :=
  ⟨loop_completes config initial steps, SEAObservationCollectionMeaning.collect_sound config steps,
    loop_calls_le_length config initial steps⟩

end Cryptopals.SEAObservationCollectionTotal
