import SEAControllerLastResolve

set_option autoImplicit false
set_option Elab.async false

/-! The source's final certified resolve and finish. Sufficient width,
singleton observations and Hasse centering make this call independent of
the matching budget or existence of a useful sampled point. The cost
here is a reached-call budget; R7.4 replaces generated-state sizes by
uniform original-prefix envelopes. -/
namespace Cryptopals.SEAControllerExactTail

open SEAObservationStepContext
open SEAObservationCollectionProgram (State)
open SEAControllerCollectionSchedule (Point)
open SEAControllerObservationDomain SEAControllerExactCompletion SEAControllerPrimePartition59

variable {p : Nat} [Fact (Nat.Prime p)]

def resolved (config : Configuration p) (certified : Bool) (root limit : Nat)
    (points : List (Point config)) (state : State) : SEAResolveProgramWork.Report :=
  SEAResolveProgramWork.compute config.csharp config.verifyObservations certified p
    (SEAGroupEntryWork.compute config.csharp p config.a config.b).a
    (SEAGroupEntryWork.compute config.csharp p config.a config.b).b
    points state.observations (2*root+2) limit

structure Report where
  result : Except Unit (Int × Nat)
  work : Nat

def compute (config : Configuration p) (root limit : Nat) (points : List (Point config)) (state : State) : Report :=
  let selected := resolved config true root limit points state
  match selected.result with
  | .ok (some value) =>
      let finished := SEAControllerFinishWork.compute config.csharp p root value state.observations
      ⟨finished.result, selected.work+finished.work+3⟩
  | _ => ⟨.error (), selected.work+1⟩

noncomputable def budget (config : Configuration p) (root limit : Nat) (points : List (Point config)) (state : State) : Nat :=
  SEAResolveProgramWork.budget p
    (SEAGroupEntryWork.compute config.csharp p config.a config.b).a
    (SEAGroupEntryWork.compute config.csharp p config.a config.b).b
    points state.observations (2*root+2) limit +
    SEAControllerFinishWork.budget p root (trace config) state.observations + 3

attribute [local irreducible] SEAControllerFinishWork.compute

theorem singleton_resolve (config : Configuration p) (certified : Bool) (root limit : Nat)
    (points : List (Point config)) (state : State)
    (sound : SEAObservationCollectionMeaning.StateSound config state) (ready : PrimeReady state.observations 1)
    (one : ∀ item ∈ state.observations, item.candidates.length = 1)
    (wide : 2*(2*root+2) < product state.observations)
    (within : |trace config| ≤ SEAControllerFinishWork.ceiling root)
    (enabled : config.verifyObservations = false ∨ certified = true) :
    (resolved config certified root limit points state).result = .ok (some (trace config)) := by
  apply SEAResolveMeaning.singletons_complete config.csharp config.verifyObservations certified p
    (SEAGroupEntryWork.compute config.csharp p config.a config.b).a
    (SEAGroupEntryWork.compute config.csharp p config.a config.b).b
    points state.observations (2*root+2) limit enabled ready (trace config)
    (sound_retains config state sound) one wide
  · have lower := (abs_le.mp within).1
    unfold SEAControllerFinishWork.ceiling at lower
    push_cast
    omega
  · have upper := (abs_le.mp within).2
    unfold SEAControllerFinishWork.ceiling at upper
    push_cast
    omega

theorem unchecked_singletons (config : Configuration p) (root limit : Nat) (points : List (Point config)) (state : State)
    (sound : SEAObservationCollectionMeaning.StateSound config state) (ready : PrimeReady state.observations 1)
    (one : ∀ item ∈ state.observations, item.candidates.length = 1)
    (wide : 2*(2*root+2) < product state.observations)
    (within : |trace config| ≤ SEAControllerFinishWork.ceiling root) (unchecked : config.verifyObservations = false) :
    (SEAControllerCollectionSchedule.resolve config root limit points state).result = .ok (some (trace config)) :=
  singleton_resolve config false root limit points state sound ready one wide within (Or.inl unchecked)

theorem complete_result (config : Configuration p) (root limit : Nat) (points : List (Point config)) (state : State)
    (sound : SEAObservationCollectionMeaning.StateSound config state) (ready : PrimeReady state.observations 1)
    (one : ∀ item ∈ state.observations, item.candidates.length = 1)
    (wide : 2*(2*root+2) < product state.observations)
    (within : |trace config| ≤ SEAControllerFinishWork.ceiling root) :
    (compute config root limit points state).result = .ok ((p : Int)+1-trace config, product state.observations) := by
  have selected := singleton_resolve config true root limit points state sound ready one wide within (Or.inr rfl)
  have finished := SEAControllerFinishWork.actual_order config.csharp p root (trace config) state.observations
    (sound_positive config state sound) within (sound_canonical config state sound) (sound_retains config state sound)
  simp only [compute, selected, finished]

theorem complete_cost (config : Configuration p) (root limit : Nat) (points : List (Point config)) (state : State)
    (sound : SEAObservationCollectionMeaning.StateSound config state) (ready : PrimeReady state.observations 1)
    (one : ∀ item ∈ state.observations, item.candidates.length = 1)
    (wide : 2*(2*root+2) < product state.observations)
    (within : |trace config| ≤ SEAControllerFinishWork.ceiling root) :
    (compute config root limit points state).work ≤ budget config root limit points state := by
  have selected := singleton_resolve config true root limit points state sound ready one wide within (Or.inr rfl)
  have canonical := SEAGroupEntryWork.canonical config.csharp p config.a config.b (Fact.out : Nat.Prime p).pos
  have resolvedCost := SEAResolveCompleteWork.complete_cost config.csharp config.verifyObservations true p
    (SEAGroupEntryWork.compute config.csharp p config.a config.b).a
    (SEAGroupEntryWork.compute config.csharp p config.a config.b).b canonical.1 canonical.2
    points state.observations (2*root+2) limit ready (sound_nonempty config state sound)
  have finished := SEAControllerFinishWork.complete_cost config.csharp p root (trace config) state.observations
    (sound_positive config state sound)
  simp only [compute, selected]
  change (resolved config true root limit points state).work + _ + 3 ≤ _
  unfold budget resolved
  omega

end Cryptopals.SEAControllerExactTail
