import SEARefinementLoopCounts
import SEAControllerCollectionEntry

set_option autoImplicit false
set_option Elab.async false

/-! Original-input branch into actual ambiguity refinement. Collection is
computed first; refinement is reached only after it declines. The computed
root/point values are shared representations of the once-only entry, and
their fee is already in collection.work. Final certification remains R7.3. -/
namespace Cryptopals.SEARefinementEntry

open SEAObservationStepContext SchoofPrimeResidue
open SEARefinementLoopMeaning
open SEAControllerExactCompletion

variable {p : Nat} [Fact (Nat.Prime p)]

structure Report where
  collection : SEAControllerCollectionSchedule.Report
  refinement : Option SEARefinementLoopProgram.Report
  work : Nat
  retained : Nat

noncomputable def compute (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p)) : Report :=
  let first := SEAControllerCollectionEntry.run config limit steps
  match first.result with
  | .ok none =>
      let refined := SEARefinementLoopProgram.start config (SEAControllerCollectionEntry.root config).value limit
        (SEAControllerPointEntry.points config limit) steps first.state first.matchingWork 0
      ⟨first, some refined, first.work+refined.work+3, first.retained+refined.retained⟩
  | _ => ⟨first, none, first.work+1, first.retained⟩

theorem collection_original (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p)) :
    (compute config limit steps).collection = SEAControllerCollectionEntry.run config limit steps := by
  unfold compute
  dsimp only
  split <;> rfl

theorem refinement_source (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (phase : SEARefinementLoopProgram.Report) (returned : (compute config limit steps).refinement = some phase) :
    (SEAControllerCollectionEntry.run config limit steps).result = .ok none ∧
      phase = SEARefinementLoopProgram.start config (SEAControllerCollectionEntry.root config).value limit
        (SEAControllerPointEntry.points config limit) steps
        (SEAControllerCollectionEntry.run config limit steps).state (SEAControllerCollectionEntry.run config limit steps).matchingWork 0 := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · rename_i declined
    exact ⟨declined, (Option.some.inj returned).symm⟩
  · cases returned

theorem no_error (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton steps) 1) :
    (compute config limit steps).collection.result ≠ .error () ∧
      ∀ phase, (compute config limit steps).refinement = some phase → phase.result ≠ .error () := by
  refine ⟨?_, ?_⟩
  · rw [collection_original]
    exact SEAControllerCollectionEntry.no_error config limit steps ready
  · intro phase returned
    obtain ⟨declined, same⟩ := refinement_source config limit steps phase returned
    have domain : Domain config steps (SEAControllerCollectionEntry.run config limit steps).state := by
      rw [SEAControllerCollectionEntry.declined_state config limit steps declined]
      exact collected_domain config steps ready
    rw [same]
    exact start_no_error config (SEAControllerCollectionEntry.root config).value limit (SEAControllerPointEntry.points config limit)
      steps _ _ 0 domain (SEAControllerCollectionEntry.actual_hasse_interval config)

theorem accepted_cardinality (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton steps) 1) (phase : SEARefinementLoopProgram.Report)
    (reached : (compute config limit steps).refinement = some phase) (value : Int × Nat)
    (returned : phase.result = .ok (some value)) :
    value.1 = (Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point : Int) := by
  obtain ⟨declined, same⟩ := refinement_source config limit steps phase reached
  have domain : Domain config steps (SEAControllerCollectionEntry.run config limit steps).state := by
    rw [SEAControllerCollectionEntry.declined_state config limit steps declined]
    exact collected_domain config steps ready
  rw [same] at returned
  exact returned_cardinality config (SEAControllerCollectionEntry.root config).value limit (SEAControllerPointEntry.points config limit)
    steps _ _ 0 _ domain (SEAPendingIndexMeaning.valid_index config.verifyObservations _) (SEAControllerCollectionEntry.actual_hasse_interval config) value returned

theorem refinement_bound (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton steps) 1) (phase : SEARefinementLoopProgram.Report)
    (reached : (compute config limit steps).refinement = some phase) : phase.refinements ≤ steps.length := by
  obtain ⟨declined, same⟩ := refinement_source config limit steps phase reached
  have collected := SEAControllerCollectionEntry.declined_state config limit steps declined
  have domain : Domain config steps (SEAControllerCollectionEntry.run config limit steps).state := by
    rw [collected]
    exact collected_domain config steps ready
  have count := SEAPendingIndexProgram.returned_length config.verifyObservations
    (SEAControllerCollectionEntry.run config limit steps).state.observations
  have moduli := SEAObservationCollectionTotal.collected_moduli config steps
  have length := congrArg List.length moduli
  simp only [List.length_map] at length
  have bounded := SEARefinementLoopCounts.refinement_bound config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) steps (SEAControllerCollectionEntry.run config limit steps).state
    (SEAControllerCollectionEntry.run config limit steps).matchingWork 0 _ domain
    (SEAPendingIndexMeaning.valid_index config.verifyObservations _)
  rw [same]
  change (SEARefinementLoopProgram.loop config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) steps _ _ 0 (SEAPendingIndexProgram.indices config.verifyObservations _)).refinements ≤ _
  have originalLength : (SEAControllerCollectionEntry.run config limit steps).state.observations.length = steps.length := by
    rw [collected]
    exact length
  rw [originalLength] at count
  omega

end Cryptopals.SEARefinementEntry
