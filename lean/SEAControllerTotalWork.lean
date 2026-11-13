import SEAControllerCollectionTotalWork
import SEAControllerRefinementTotalWork

set_option autoImplicit false
set_option Elab.async false

/-! Whole selected-prefix controller: actual first returns, refinement and
certification are summed with once-only root and point preparation. The
selector is an explicit boundary until R8; original field/curve guards
are joined by SEAControllerOriginalEntry, not silently omitted. -/
namespace Cryptopals.SEAControllerTotalWork

open SEAObservationStepContext SchoofPrimeResidue SEAControllerCompletionProgram
open SEAControllerExactCompletion SEAControllerPrimePartition59

variable {p : Nat} [Fact (Nat.Prime p)]

noncomputable def budget (config : Configuration p) (selected : List (Auxiliary p)) (limit : Nat) : Nat :=
  SEAControllerCollectionTotalWork.budget config selected limit+
    SEAControllerRefinementTotalWork.budget config selected limit+
    SEAUniformControllerCalls.tailPrice config selected limit+6

attribute [local irreducible] SEAControllerCollectionEntry.run refinement SEAControllerExactTail.compute
  SEAControllerCollectionTotalWork.budget SEAControllerRefinementTotalWork.budget SEAUniformControllerCalls.tailPrice

theorem complete_cost (config : Configuration p) (limit : Nat) (selected : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton selected) 1)
    (wide : 2*(2*(SEAControllerCollectionEntry.root config).value+2) < product (SEAControllerObservationDomain.skeleton selected)) :
    (compute config limit selected).work+(compute config limit selected).retained ≤ budget config selected limit := by
  have first := SEAControllerCollectionTotalWork.entry_complete_cost config selected limit ready
  unfold compute
  dsimp only
  split
  · dsimp only [budget]; omega
  · dsimp only [budget]; omega
  · rename_i declined
    have second := SEAControllerRefinementTotalWork.original_complete_cost config selected limit ready declined
    split
    · dsimp only [budget]; omega
    · dsimp only [budget]; omega
    · rename_i returned
      split
      · have invariant := SEAControllerReachedEnvelope.refinement_invariant config limit selected ready declined
        have domain := SEAControllerCompletionMeaning.final_domain config limit selected ready declined
        have one := SEAControllerCompletionMeaning.final_singletons config limit selected ready declined returned
        have finalWide : 2*(2*(SEAControllerCollectionEntry.root config).value+2) <
            product (refinement config limit selected).state.observations := by
          rw [SEAControllerCompletionMeaning.final_product config limit selected ready declined]
          exact wide
        have tail := SEAUniformControllerCalls.final_tail_cost config selected _ limit invariant domain.2.1 one finalWide
        dsimp only [budget]
        omega
      · dsimp only [budget]; omega

theorem completes_with_budget (config : Configuration p) (limit : Nat) (selected : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton selected) 1)
    (wide : 2*(2*(SEAControllerCollectionEntry.root config).value+2) < product (SEAControllerObservationDomain.skeleton selected)) :
    (∃ value, (compute config limit selected).result = .ok value ∧
      value.1 = (Nat.card (QuadraticTwistCount.shortCurve (config.a : ZMod p) (config.b : ZMod p)).Point : Int)) ∧
      (compute config limit selected).work+(compute config limit selected).retained ≤ budget config selected limit :=
  ⟨SEAControllerCompletionMeaning.completes config limit selected ready wide, complete_cost config limit selected ready wide⟩

end Cryptopals.SEAControllerTotalWork
