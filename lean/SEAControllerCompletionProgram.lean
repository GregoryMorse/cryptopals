import SEAControllerExactTail

set_option autoImplicit false
set_option Elab.async false

/-! The complete selected-prefix controller, following the hosts' source
order. Root/point entry occurs in collection; refinement reuses those
values. Only verified mode invokes final certification. The final error
is retained explicitly until completion is proved on generated domains.
R8 supplies the selected prefix; R7.4 supplies uniform total prices. -/
namespace Cryptopals.SEAControllerCompletionProgram

open SEAObservationStepContext SchoofPrimeResidue
open SEAObservationCollectionProgram (State)

variable {p : Nat} [Fact (Nat.Prime p)]

structure Report where
  result : Except Unit (Int × Nat)
  state : State
  work : Nat
  retained : Nat

noncomputable def refinement (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p)) :
    SEARefinementLoopProgram.Report :=
  let first := SEAControllerCollectionEntry.run config limit steps
  SEARefinementLoopProgram.start config (SEAControllerCollectionEntry.root config).value limit
    (SEAControllerPointEntry.points config limit) steps first.state first.matchingWork 0

noncomputable def compute (config : Configuration p) (limit : Nat) (steps : List (Auxiliary p)) : Report :=
  let first := SEAControllerCollectionEntry.run config limit steps
  match first.result with
  | .error () => ⟨.error (), first.state, first.work+1, first.retained⟩
  | .ok (some value) => ⟨.ok value, first.state, first.work+2, first.retained⟩
  | .ok none =>
      let second := refinement config limit steps
      let paid := first.work+second.work+3
      let retained := first.retained+second.retained
      match second.result with
      | .error () => ⟨.error (), second.state, paid+1, retained⟩
      | .ok (some value) => ⟨.ok value, second.state, paid+2, retained⟩
      | .ok none =>
          if config.verifyObservations then
            let final := SEAControllerExactTail.compute config (SEAControllerCollectionEntry.root config).value limit
              (SEAControllerPointEntry.points config limit) second.state
            ⟨final.result, second.state, paid+final.work+3, retained⟩
          else ⟨.error (), second.state, paid+1, retained⟩

end Cryptopals.SEAControllerCompletionProgram
