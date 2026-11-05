import SEAAtkinFrobeniusStepBounds
import SEAAtkinComposeMeaning
import SEAAtkinFrobeniusSeedMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Derive the actual step's tower-prefix and selected-array meanings.
The reciprocal premise here is an invariant produced by the fresh seed
and preserved through all earlier operations, not an external oracle. -/
namespace Cryptopals.SEAAtkinFrobeniusStepMeaning

open SchoofModularProductWork SEAAtkinFrobeniusSeedWork SEAAtkinFrobeniusStepWork
open SEAAtkinMutableCache SEAAtkinSourceCache SEAAtkinIntegerCompose

theorem grow_powers (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (state : Runtime)
    (correct : Reciprocal p input.initial state.cache) :
    (grow host p input state).state.powers=growCache p input.initial state.powers := by
  change state.powers++[(SEAAtkinComposeWork.compute host p input.initial _ _ state.cache).value]=_
  rw [SEAAtkinComposeMeaning.erases host p input.initial _ _ state.cache input.canonical correct]
  rfl

theorem erases (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bit : Nat) (selected : Bool) (accumulator : List Int) (state : Runtime)
    (correct : Reciprocal p input.initial state.cache) :
    ((step host p input bit selected accumulator state).state.powers,
      (step host p input bit selected accumulator state).value)=cacheStep p input.initial bit state.powers selected accumulator := by
  let after : Growth := if bit=state.powers.length then grow host p input state else ⟨state,0⟩
  have afterPowers : after.state.powers=(if bit=state.powers.length then growCache p input.initial state.powers else state.powers) := by
    dsimp only [after]
    split
    · exact grow_powers host p input state correct
    · rfl
  have afterCorrect : Reciprocal p input.initial after.state.cache := by
    dsimp only [after]
    split
    · exact SEAAtkinFrobeniusStepBounds.grow_reciprocal host p input state correct
    · exact correct
  cases selected with
  | false =>
      change (after.state.powers,accumulator)=(_,accumulator)
      rw [afterPowers]
  | true =>
      change (after.state.powers,(SEAAtkinComposeWork.compute host p input.initial after.state.powers[bit]! accumulator after.state.cache).value)=_
      rw [SEAAtkinComposeMeaning.erases host p input.initial _ _ after.state.cache input.canonical afterCorrect,afterPowers]
      rfl

theorem from_prefix (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bit count : Nat) (selected : Bool) (accumulator : List Int) (state : Runtime)
    (correct : Reciprocal p input.initial state.cache) (powers : state.powers=towerPrefix p input.initial count)
    (ready : bit≤count) (nonempty : 0<count) :
    ((step host p input bit selected accumulator state).state.powers,
      (step host p input bit selected accumulator state).value)=
        (towerPrefix p input.initial (max count (bit+1)),
          if selected then integerCompose p input.initial (sourceTower p input.initial bit) accumulator else accumulator) := by
  rw [erases host p input bit selected accumulator state correct,powers]
  exact cache_step_from_prefix p input.initial bit count selected accumulator ready nonempty

end Cryptopals.SEAAtkinFrobeniusStepMeaning
