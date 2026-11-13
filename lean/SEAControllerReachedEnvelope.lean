import SEARefinementEnvelope
import SEAControllerCompletionMeaning
import SEAControllerCollectionPrefix

set_option autoImplicit false
set_option Elab.async false

/-! All actual controller states inherit the original-selected envelope.
Collection output is a computed prefix even on early return. Refinement
is reached only after collection declines and therefore has its complete
generated alignment/cache domain. No observed-state size is a premise. -/
namespace Cryptopals.SEAControllerReachedEnvelope

open SEAObservationStepContext SchoofPrimeResidue
open SEAControllerStateEnvelope SEAControllerCompletionProgram SEAControllerExactCompletion

variable {p : Nat} [Fact (Nat.Prime p)]

theorem collection_invariant (config : Configuration p) (limit : Nat) (selected : List (Auxiliary p)) :
    Invariant config selected (SEAControllerCollectionEntry.run config limit selected).state := by
  obtain ⟨reached, reachedPrefix, same⟩ := SEAControllerCollectionPrefix.run_prefix config limit selected
  rw [same]
  exact collect_invariant config selected reached reachedPrefix

theorem refinement_invariant (config : Configuration p) (limit : Nat) (selected : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton selected) 1)
    (declined : (SEAControllerCollectionEntry.run config limit selected).result = .ok none) :
    Invariant config selected (refinement config limit selected).state :=
  SEARefinementEnvelope.start_invariant config selected (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) selected (SEAControllerCollectionEntry.run config limit selected).state
    (SEAControllerCollectionEntry.run config limit selected).matchingWork 0
    (SEAControllerCompletionMeaning.input_domain config limit selected ready declined)
    (collection_invariant config limit selected)

attribute [local irreducible] SEAControllerCollectionEntry.run refinement SEAControllerExactTail.compute

theorem completion_invariant (config : Configuration p) (limit : Nat) (selected : List (Auxiliary p))
    (ready : PrimeReady (SEAControllerObservationDomain.skeleton selected) 1) :
    Invariant config selected (compute config limit selected).state := by
  have first := collection_invariant config limit selected
  unfold compute
  dsimp only
  split
  · exact first
  · exact first
  · rename_i declined
    have second := refinement_invariant config limit selected ready declined
    split
    · exact second
    · exact second
    · split <;> exact second

end Cryptopals.SEAControllerReachedEnvelope
