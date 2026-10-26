import SchoofPairProductWork
import SchoofCanonicalNegationWork

set_option autoImplicit false

/-! The source norm: three reduced products, a source-order cubic read,
native polynomial negation and a reduced sum. Its output is generated. -/
namespace Cryptopals.SchoofPairNormWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofCubicCacheWork

abbrev Value := SchoofPairProductWork.Value
abbrev Call := SchoofBinaryPowerWork.Step (List Int) State

structure Trace where
  first : Call
  second : Call
  loaded : Call
  scaled : Call
  negative : List Int
  answer : Call

def trace (csharp : Bool) (p : Nat) (initial cubic : List Int) (value : Value) (state : State) : Trace :=
  let first := multiply csharp p initial value.1 value.1 state
  let second := multiply csharp p initial value.2 value.2 first.state
  let loaded := load csharp p initial cubic second.state
  let scaled := multiply csharp p initial second.value loaded.value loaded.state
  let negative := SchoofCanonicalNegationWork.host csharp p scaled.value
  let answer := add csharp p initial first.value negative scaled.state
  ⟨first,second,loaded,scaled,negative,answer⟩

def step (csharp : Bool) (p : Nat) (initial cubic : List Int) (value : Value) (state : State) : Call :=
  let actual := trace csharp p initial cubic value state
  ⟨actual.answer.value,actual.answer.state,
    actual.first.cost+actual.second.cost+actual.loaded.cost+actual.scaled.cost+
      SchoofCanonicalNegationWork.cost csharp p actual.scaled.value+actual.answer.cost+12⟩

def budget (height degree width : Nat) : Nat :=
  3*SchoofModularProductWork.budget height degree width+
    SchoofCanonicalNegationWork.budget height width+SchoofModularSumWork.budget height degree width+14

theorem step_normalized (csharp : Bool) (p : Nat) (positive : 0<p)
    (initial cubic : List Int) (value : Value) (state : State) :
    normalizeFieldArray p (step csharp p initial cubic value state).value=
      (step csharp p initial cubic value state).value := by
  let actual := trace csharp p initial cubic value state
  exact SchoofModularSumWork.value_canonical csharp p positive initial actual.first.value actual.negative actual.scaled.state.cache

theorem step_closed (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0<width) (cubicBound : Bounded height width cubic)
    (value : Value) (state : State) (bounded : SchoofPairProductWork.BoundedValue height width value)
    (valid : BoundedState p height width state) :
    Bounded height width (step csharp p initial cubic value state).value ∧
    BoundedState p height width (step csharp p initial cubic value state).state ∧
    (step csharp p initial cubic value state).cost+
        potential height initial.length width (step csharp p initial cubic value state).state ≤
      budget height initial.length width+potential height initial.length width state := by
  let actual := trace csharp p initial cubic value state
  have first := multiply_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    value.1 value.1 state bounded.1 bounded.1 valid
  have second := multiply_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    value.2 value.2 actual.first.state bounded.2 bounded.2 first.2.1
  have loaded := load_bounded csharp p height width (by omega) within initial cubic degreeBound cubicBound actual.second.state second.2.1
  have scaled := multiply_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    actual.second.value actual.loaded.value actual.loaded.state second.1 loaded.1 loaded.2
  have scaledCanonical := SchoofModularProductWork.value_canonical csharp p (by omega : 0<p)
    initial actual.second.value actual.loaded.value actual.loaded.state.cache
  have negative := SchoofCanonicalNegationWork.host_bounded csharp p height width (by omega) within
    actual.scaled.value scaledCanonical scaled.1.1
  have negWork := SchoofCanonicalNegationWork.cost_bound csharp p height width within actual.scaled.value
    (SchoofPolynomialArrayBounds.canonical_cells p (by omega) _ scaledCanonical) scaled.1.1
  have answer := add_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    actual.first.value actual.negative actual.scaled.state first.1 negative scaled.2.1
  have loadWork := load_potential csharp p height width oneLt within initial cubic initialValid degreeBound
    widthPositive cubicBound actual.second.state second.2.1
  have before : potential height initial.length width actual.second.state=potential height initial.length width state := rfl
  have after : potential height initial.length width actual.answer.state=potential height initial.length width actual.loaded.state := rfl
  change actual.loaded.cost+potential height initial.length width actual.loaded.state ≤
    2+potential height initial.length width actual.second.state at loadWork
  rw [before] at loadWork
  refine ⟨answer.1,answer.2.1,?_⟩
  change actual.first.cost+actual.second.cost+actual.loaded.cost+actual.scaled.cost+
    SchoofCanonicalNegationWork.cost csharp p actual.scaled.value+actual.answer.cost+12+
    potential height initial.length width actual.answer.state ≤ _
  rw [after]
  have a := first.2.2
  have b := second.2.2
  have c := scaled.2.2
  have d := answer.2.2
  unfold budget
  change actual.first.cost <= SchoofModularProductWork.budget height initial.length width at a
  change actual.second.cost <= SchoofModularProductWork.budget height initial.length width at b
  change actual.scaled.cost <= SchoofModularProductWork.budget height initial.length width at c
  change actual.answer.cost <= SchoofModularSumWork.budget height initial.length width at d
  omega

theorem step_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (value : Value) (state : State)
    (correct : Correct p initial cubic state) :
    Correct p initial cubic (step csharp p initial cubic value state).state := by
  let actual := trace csharp p initial cubic value state
  have first := multiply_correct csharp p initial cubic value.1 value.1 state correct
  have second := multiply_correct csharp p initial cubic value.2 value.2 actual.first.state first
  have loaded := load_correct csharp p initial cubic initialValid actual.second.state second
  have scaled := multiply_correct csharp p initial cubic actual.second.value actual.loaded.value actual.loaded.state loaded
  exact add_correct csharp p initial cubic actual.first.value actual.negative actual.scaled.state scaled

def manual (p : Nat) (initial cubic : List Int) (value : Value) : List Int :=
  SchoofModularSumWork.manual p initial
    (SchoofModularProductWork.manual p initial value.1 value.1)
    (sourceIntegerNeg p (SchoofModularProductWork.manual p initial
      (SchoofModularProductWork.manual p initial value.2 value.2) (SchoofCubicCacheWork.manual p initial cubic)))

theorem value_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (value : Value) (state : State)
    (correct : Correct p initial cubic state) :
    (step csharp p initial cubic value state).value=manual p initial cubic value := by
  let actual := trace csharp p initial cubic value state
  have first := multiply_correct csharp p initial cubic value.1 value.1 state correct
  have second := multiply_correct csharp p initial cubic value.2 value.2 actual.first.state first
  have loaded := load_correct csharp p initial cubic initialValid actual.second.state second
  have scaled := multiply_correct csharp p initial cubic actual.second.value actual.loaded.value actual.loaded.state loaded
  have firstValue := multiply_manual csharp p initial cubic value.1 value.1 initialValid state correct
  have secondValue := multiply_manual csharp p initial cubic value.2 value.2 initialValid actual.first.state first
  have loadedValue := load_manual csharp p initial cubic initialValid actual.second.state second
  have scaledValue := multiply_manual csharp p initial cubic actual.second.value actual.loaded.value initialValid actual.loaded.state loaded
  have negativeValue := SchoofCanonicalNegationWork.host_eq_source csharp p (Fact.out : Nat.Prime p).pos actual.scaled.value
    (SchoofModularProductWork.value_canonical csharp p (Fact.out : Nat.Prime p).pos initial
      actual.second.value actual.loaded.value actual.loaded.state.cache)
  have answerValue := add_manual csharp p initial cubic actual.first.value actual.negative initialValid actual.scaled.state scaled
  change actual.first.value=_ at firstValue
  change actual.second.value=_ at secondValue
  change actual.loaded.value=_ at loadedValue
  change actual.scaled.value=_ at scaledValue
  change actual.negative=_ at negativeValue
  change actual.answer.value=_ at answerValue
  change actual.answer.value=_
  rw [answerValue,negativeValue,scaledValue,secondValue,loadedValue,firstValue]
  rfl

theorem step_ready (csharp : Bool) (p : Nat) (initial cubic : List Int) (value : Value) (state : State) :
    (step csharp p initial cubic value state).state.cubic.isSome=true := by
  let actual := trace csharp p initial cubic value state
  change actual.loaded.state.cubic.isSome=true
  change (load csharp p initial cubic actual.second.state).state.cubic.isSome=true
  rw [load_ready]
  rfl

theorem step_length (csharp : Bool) (p : Nat) (initial cubic : List Int) (value : Value) (state : State) :
    (step csharp p initial cubic value state).value.length <= initial.length := by
  let actual := trace csharp p initial cubic value state
  exact SchoofModularSumWork.value_length csharp p initial actual.first.value actual.negative actual.scaled.state.cache

end Cryptopals.SchoofPairNormWork
