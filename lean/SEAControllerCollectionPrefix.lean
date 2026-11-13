import SEAControllerCollectionEntry

set_option autoImplicit false
set_option Elab.async false

/-! The state at any actual first return is exactly a computed collector
prefix, including cache and ordinary witness. No successful state sequence
is supplied. This also identifies the original-input entry's reached state. -/
namespace Cryptopals.SEAControllerCollectionPrefix

open SEAObservationStepContext SchoofPrimeResidue SEAControllerCollectionSchedule
open SEAObservationCollectionProgram (State advance)

variable {p : Nat} [Fact (Nat.Prime p)]

attribute [local irreducible] advance resolve SEAControllerFinishWork.compute

theorem loop_prefix (config : Configuration p) (root limit : Nat) (points : List (Point config))
    (state : State) (spent : Nat) (steps : List (Auxiliary p)) :
    ∃ reached, reached <+: steps ∧
      (loop config root limit points state spent steps).state =
        (SEAObservationCollectionProgram.loop config state reached).state := by
  induction steps generalizing state spent with
  | nil => exact ⟨[], ⟨[], rfl⟩, rfl⟩
  | cons step rest ih =>
      simp only [loop, SEAObservationCollectionTotal.advance_completes config step state, ite_true]
      split
      · refine ⟨[step], ⟨rest, rfl⟩, ?_⟩
        simp only [SEAObservationCollectionProgram.loop, SEAObservationCollectionTotal.advance_completes config step state, ite_true]
      · refine ⟨[step], ⟨rest, rfl⟩, ?_⟩
        simp only [SEAObservationCollectionProgram.loop, SEAObservationCollectionTotal.advance_completes config step state, ite_true]
      · obtain ⟨reached, ⟨suffix, all⟩, same⟩ := ih (advance config step state).state
          (spent + (resolve config root limit points (advance config step state).state).counter)
        refine ⟨step :: reached, ⟨suffix, by simpa only [List.cons_append] using congrArg (List.cons step) all⟩, ?_⟩
        simpa only [SEAObservationCollectionProgram.loop, SEAObservationCollectionTotal.advance_completes config step state, ite_true] using same

theorem run_prefix (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p)) :
    ∃ reached, reached <+: steps ∧
      (SEAControllerCollectionEntry.run config limit steps).state =
        (SEAObservationCollectionProgram.collect config reached).state := by
  simpa only [SEAControllerCollectionEntry.run, start, SEAObservationCollectionProgram.collect] using
    loop_prefix config (SEAControllerCollectionEntry.root config).value limit (SEAControllerPointEntry.points config limit)
      SEAObservationCollectionProgram.initial 0 steps

end Cryptopals.SEAControllerCollectionPrefix
