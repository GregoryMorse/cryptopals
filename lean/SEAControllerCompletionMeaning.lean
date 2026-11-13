import SEAControllerCompletionProgram

set_option autoImplicit false
set_option Elab.async false

/-! Deterministic completion of the actual controller on a ready, wide
selected prefix. No matching success or point-availability premise occurs.
R8 discharges selection; R7.4 and R9 still supply total original-input
cost and size substitution. This does not assert protocol reliability. -/
namespace Cryptopals.SEAControllerCompletionMeaning

open SEAObservationStepContext SchoofPrimeResidue SEAControllerCompletionProgram
open SEAObservationCollectionProgram (State)
open SEARefinementLoopMeaning SEAControllerExactCompletion SEAControllerPrimePartition59

variable {p : Nat} [Fact (Nat.Prime p)]

attribute [local irreducible] SEAControllerCollectionEntry.run SEAControllerExactTail.compute

theorem input_domain (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton steps) 1)
    (declined : (SEAControllerCollectionEntry.run config limit steps).result = .ok none) :
    Domain config steps (SEAControllerCollectionEntry.run config limit steps).state := by
  rw [SEAControllerCollectionEntry.declined_state config limit steps declined]
  exact collected_domain config steps ready

theorem final_domain (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton steps) 1)
    (declined : (SEAControllerCollectionEntry.run config limit steps).result = .ok none) :
    Domain config steps (refinement config limit steps).state :=
  domain_preserved config (SEAControllerCollectionEntry.root config).value limit (SEAControllerPointEntry.points config limit)
    steps (SEAControllerCollectionEntry.run config limit steps).state
    (SEAControllerCollectionEntry.run config limit steps).matchingWork 0 _
    (input_domain config limit steps ready declined) (SEAPendingIndexMeaning.valid_index config.verifyObservations _)

theorem final_singletons (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton steps) 1)
    (declined : (SEAControllerCollectionEntry.run config limit steps).result = .ok none)
    (returned : (refinement config limit steps).result = .ok none) :
    ∀ item ∈ (refinement config limit steps).state.observations, item.candidates.length = 1 :=
  SEARefinementAmbiguity.start_singletons config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) steps _ _ 0 (input_domain config limit steps ready declined) returned

theorem final_product (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton steps) 1)
    (declined : (SEAControllerCollectionEntry.run config limit steps).result = .ok none) :
    product (refinement config limit steps).state.observations = product (SEAControllerObservationDomain.skeleton steps) := by
  have same := (final_domain config limit steps ready declined).2.2.1.trans
    (SEAControllerObservationDomain.skeleton_moduli steps).symm
  have casted := congrArg (List.map Int.toNat) same
  simpa only [product, List.map_map, Function.comp_def] using congrArg List.prod casted

theorem unchecked_returns (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton steps) 1)
    (wide : 2*(2*(SEAControllerCollectionEntry.root config).value+2) < product (SEAControllerObservationDomain.skeleton steps))
    (declined : (SEAControllerCollectionEntry.run config limit steps).result = .ok none)
    (unchecked : config.verifyObservations = false) :
    (refinement config limit steps).result ≠ .ok none := by
  intro returned
  have nonempty : steps ≠ [] := by
    intro empty
    subst steps
    simp only [SEAControllerObservationDomain.skeleton, List.map_nil, product, List.prod_nil] at wide
    omega
  have lastCollection : (SEAControllerCollectionSchedule.resolve config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) (SEAControllerCollectionEntry.run config limit steps).state).result = .ok none := by
    simp only [SEAControllerCollectionEntry.run, SEAControllerCollectionSchedule.start] at declined ⊢
    exact SEAControllerLastResolve.collection_declined config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) SEAObservationCollectionProgram.initial 0 steps nonempty declined
  have last := SEAControllerLastResolve.refinement_declined config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) steps (SEAControllerCollectionEntry.run config limit steps).state
    (SEAControllerCollectionEntry.run config limit steps).matchingWork 0 _ (input_domain config limit steps ready declined)
    (SEAPendingIndexMeaning.valid_index config.verifyObservations _) lastCollection returned
  have final := final_domain config limit steps ready declined
  have wideFinal : 2*(2*(SEAControllerCollectionEntry.root config).value+2) < product (refinement config limit steps).state.observations := by
    rw [final_product config limit steps ready declined]
    exact wide
  have selected := SEAControllerExactTail.unchecked_singletons config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) (refinement config limit steps).state final.1 final.2.1
    (final_singletons config limit steps ready declined returned) wideFinal
    (SEAControllerCollectionEntry.actual_hasse_interval config) unchecked
  change (SEAControllerCollectionSchedule.resolve config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) (refinement config limit steps).state).result = .ok none at last
  rw [selected] at last
  cases last

theorem final_certified (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton steps) 1)
    (wide : 2*(2*(SEAControllerCollectionEntry.root config).value+2) < product (SEAControllerObservationDomain.skeleton steps))
    (declined : (SEAControllerCollectionEntry.run config limit steps).result = .ok none)
    (returned : (refinement config limit steps).result = .ok none) :
    (SEAControllerExactTail.compute config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) (refinement config limit steps).state).result =
      .ok ((p : Int)+1-trace config, product (SEAControllerObservationDomain.skeleton steps)) := by
  have final := final_domain config limit steps ready declined
  have wideFinal : 2*(2*(SEAControllerCollectionEntry.root config).value+2) < product (refinement config limit steps).state.observations := by
    rw [final_product config limit steps ready declined]
    exact wide
  have finished := SEAControllerExactTail.complete_result config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) (refinement config limit steps).state final.1 final.2.1
    (final_singletons config limit steps ready declined returned) wideFinal (SEAControllerCollectionEntry.actual_hasse_interval config)
  simpa only [final_product config limit steps ready declined] using finished

theorem completes (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton steps) 1)
    (wide : 2*(2*(SEAControllerCollectionEntry.root config).value+2) < product (SEAControllerObservationDomain.skeleton steps)) :
    ∃ value, (compute config limit steps).result = .ok value ∧
      value.1 = (Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point : Int) := by
  have safe := SEAControllerCollectionEntry.no_error config limit steps ready
  unfold compute
  dsimp only
  split
  · exact False.elim (safe (by assumption))
  · rename_i value returned
    exact ⟨value, rfl, SEAControllerCollectionEntry.returned_cardinality config limit steps ready value returned⟩
  · rename_i declined
    have domain := input_domain config limit steps ready declined
    have secondSafe := start_no_error config (SEAControllerCollectionEntry.root config).value limit
      (SEAControllerPointEntry.points config limit) steps (SEAControllerCollectionEntry.run config limit steps).state
      (SEAControllerCollectionEntry.run config limit steps).matchingWork 0 domain (SEAControllerCollectionEntry.actual_hasse_interval config)
    split
    · exact False.elim (secondSafe (by assumption))
    · rename_i value returned
      exact ⟨value, rfl, SEARefinementLoopMeaning.returned_cardinality config (SEAControllerCollectionEntry.root config).value limit
        (SEAControllerPointEntry.points config limit) steps _ _ 0 _ domain
        (SEAPendingIndexMeaning.valid_index config.verifyObservations _) (SEAControllerCollectionEntry.actual_hasse_interval config) value returned⟩
    · rename_i returned
      split
      · have finished := final_certified config limit steps ready wide declined returned
        refine ⟨_, finished, ?_⟩
        unfold SEAObservationStepContext.trace SchoofGeneralFrobenius.actualTrace
        omega
      · rename_i unchecked
        exact False.elim (unchecked_returns config limit steps ready wide declined (Bool.eq_false_of_not_eq_true unchecked) returned)

theorem no_wrong_or_missing (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton steps) 1)
    (wide : 2*(2*(SEAControllerCollectionEntry.root config).value+2) < product (SEAControllerObservationDomain.skeleton steps)) :
    (compute config limit steps).result ≠ .error () ∧
      ∀ value, (compute config limit steps).result = .ok value →
        value.1 = (Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point : Int) := by
  obtain ⟨actual, returned, cardinality⟩ := completes config limit steps ready wide
  constructor
  · rw [returned]
    simp
  · intro value found
    have same := Except.ok.inj (returned.symm.trans found)
    exact (congrArg Prod.fst same).symm.trans cardinality

end Cryptopals.SEAControllerCompletionMeaning
