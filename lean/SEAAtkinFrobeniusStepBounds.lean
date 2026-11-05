import SEAAtkinFrobeniusStepWork

set_option autoImplicit false
set_option Elab.async false

/-! Closure and complete per-bit prices for the actual retained cache.
An extension is charged even at a zero bit. Its reciprocal is retained
by the subsequent selected composition and by later calls. -/
namespace Cryptopals.SEAAtkinFrobeniusStepBounds

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork SchoofModularProductWork
open SEAAtkinFrobeniusSeedWork SEAAtkinFrobeniusStepWork

theorem grow_reciprocal (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (state : Runtime)
    (correct : Reciprocal p input.initial state.cache) :
    Reciprocal p input.initial (grow host p input state).state.cache :=
  SEAAtkinComposeWork.reciprocal_preserved host p input.initial _ _ state.cache correct

theorem length_max (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (bit : Nat) (selected : Bool)
    (accumulator : List Int) (state : Runtime) (ready : bit≤state.powers.length) :
    (step host p input bit selected accumulator state).state.powers.length=max state.powers.length (bit+1) := by
  rw [SEAAtkinFrobeniusStepWork.length_exact,extensions_exact]
  by_cases boundary : bit=state.powers.length <;> simp only [boundary,↓reduceIte] <;> omega

theorem ready_after (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (bit : Nat) (selected : Bool)
    (accumulator : List Int) (state : Runtime) (ready : bit≤state.powers.length) :
    bit<(step host p input bit selected accumulator state).state.powers.length := by
  rw [length_max host p input bit selected accumulator state ready]
  omega

theorem closed (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (bit : Nat) (selected : Bool)
    (accumulator : List Int) (state : Runtime) (ready : bit≤state.powers.length)
    (accBound : Bounded p.size input.initial.length accumulator) (safe : BoundedRuntime p input.initial.length state) :
    Bounded p.size input.initial.length (step host p input bit selected accumulator state).value ∧
      BoundedRuntime p input.initial.length (step host p input bit selected accumulator state).state := by
  let after : Growth := if bit=state.powers.length then grow host p input state else ⟨state,0⟩
  have afterSafe : BoundedRuntime p input.initial.length after.state := by
    dsimp only [after]
    split
    · exact grow_safe host p input state safe
    · exact safe
  have within : bit<after.state.powers.length := by
    dsimp only [after]
    split
    · rw [grow_length]; omega
    · change bit<state.powers.length
      omega
  cases selected with
  | false => exact ⟨accBound,afterSafe⟩
  | true =>
      have composed := compose_closed host p input after.state.powers[bit]! accumulator
        (index_bound p _ after.state afterSafe bit within) accBound after.state.cache afterSafe.2.2
      exact ⟨composed.1,afterSafe.1,afterSafe.2.1,composed.2.1⟩

theorem reciprocal (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) (bit : Nat) (selected : Bool)
    (accumulator : List Int) (state : Runtime) (correct : Reciprocal p input.initial state.cache) :
    Reciprocal p input.initial (step host p input bit selected accumulator state).state.cache := by
  let after : Growth := if bit=state.powers.length then grow host p input state else ⟨state,0⟩
  have afterCorrect : Reciprocal p input.initial after.state.cache := by
    dsimp only [after]
    split
    · exact grow_reciprocal host p input state correct
    · exact correct
  cases selected with
  | false => exact afterCorrect
  | true => exact SEAAtkinComposeWork.reciprocal_preserved host p input.initial _ _ after.state.cache afterCorrect

theorem complete_cost (host : Bool) (p cap : Nat) [Fact (Nat.Prime p)] (input : Input p) (bit : Nat) (selected : Bool)
    (accumulator : List Int) (state : Runtime) (ready : bit≤state.powers.length)
    (accBound : Bounded p.size input.initial.length accumulator) (safe : BoundedRuntime p input.initial.length state)
    (length : state.powers.length≤cap) (bitBound : bit<cap) :
    (step host p input bit selected accumulator state).cost≤
      (step host p input bit selected accumulator state).extensions*growthBudget host p input.initial.length cap+
        (if selected then 1 else 0)*selectionBudget host p input.initial.length cap+controlBudget cap+4 := by
  let after : Growth := if bit=state.powers.length then grow host p input state else ⟨state,0⟩
  have afterSafe : BoundedRuntime p input.initial.length after.state := by
    dsimp only [after]
    split
    · exact grow_safe host p input state safe
    · exact safe
  have within : bit<after.state.powers.length := by
    dsimp only [after]
    split
    · rw [grow_length]; omega
    · change bit<state.powers.length
      omega
  have afterLength : after.state.powers.length≤cap := by
    dsimp only [after]
    split
    · rw [grow_length]; omega
    · exact length
  have growth : after.cost≤(if bit=state.powers.length then 1 else 0)*growthBudget host p input.initial.length cap := by
    dsimp only [after]
    split
    · simpa only [Nat.one_mul] using grow_cost host p cap input state safe length
    · simp
  have test := read_cost bit state.powers.length cap (by omega) length
  rw [extensions_exact]
  cases selected with
  | false =>
      change after.cost+readCost bit state.powers.length+4≤_
      simp only [Bool.false_eq_true,↓reduceIte,Nat.zero_mul,Nat.add_zero]
      omega
  | true =>
      have selection := (compose_closed host p input after.state.powers[bit]! accumulator
        (index_bound p _ after.state afterSafe bit within) accBound after.state.cache afterSafe.2.2).2.2
      have read := read_cost bit after.state.powers.length cap (by omega) afterLength
      change after.cost+readCost bit after.state.powers.length+
        (SEAAtkinComposeWork.compute host p input.initial after.state.powers[bit]! accumulator after.state.cache).cost+
          readCost bit state.powers.length+4≤_
      simp only [↓reduceIte,Nat.one_mul]
      unfold selectionBudget
      omega

end Cryptopals.SEAAtkinFrobeniusStepBounds
