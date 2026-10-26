import SchoofCubicCacheWork
import SchoofBinaryPotentialWork

set_option autoImplicit false

/-! Exact five-product/two-sum quadratic pair multiplication. The cubic
is loaded between the second and third products, matching both hosts.
Its first-fill cost is carried by a state potential, rather than charged
anew on every later multiplication. -/
namespace Cryptopals.SchoofPairProductWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofCubicCacheWork

abbrev Value := List Int × List Int

def BoundedValue (height width : Nat) (value : Value) : Prop :=
  Bounded height width value.1 ∧ Bounded height width value.2

abbrev Call := SchoofBinaryPowerWork.Step (List Int) State

structure Trace where
  ll : Call
  yy : Call
  loaded : Call
  scaled : Call
  constant : Call
  cross1 : Call
  cross2 : Call
  linear : Call

def trace (csharp : Bool) (p : Nat) (initial cubic : List Int) (left right : Value) (state : State) : Trace :=
  let ll := multiply csharp p initial left.1 right.1 state
  let yy := multiply csharp p initial left.2 right.2 ll.state
  let loaded := load csharp p initial cubic yy.state
  let scaled := multiply csharp p initial yy.value loaded.value loaded.state
  let constant := add csharp p initial ll.value scaled.value scaled.state
  let cross1 := multiply csharp p initial left.1 right.2 constant.state
  let cross2 := multiply csharp p initial left.2 right.1 cross1.state
  let linear := add csharp p initial cross1.value cross2.value cross2.state
  ⟨ll,yy,loaded,scaled,constant,cross1,cross2,linear⟩

def step (csharp : Bool) (p : Nat) (initial cubic : List Int) (left right : Value) (state : State) :
    SchoofBinaryPowerWork.Step Value State :=
  let actual := trace csharp p initial cubic left right state
  ⟨(actual.constant.value,actual.linear.value),actual.linear.state,
    actual.ll.cost+actual.yy.cost+actual.loaded.cost+actual.scaled.cost+
      actual.constant.cost+actual.cross1.cost+actual.cross2.cost+actual.linear.cost+10⟩

def Good (p height width budget : Nat) (call : Call) : Prop :=
  Bounded height width call.value ∧ BoundedState p height width call.state ∧ call.cost ≤ budget

theorem trace_bounded (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0<width) (cubicBound : Bounded height width cubic)
    (left right : Value) (state : State) (hl : BoundedValue height width left) (hr : BoundedValue height width right)
    (valid : BoundedState p height width state) :
    let actual := trace csharp p initial cubic left right state
    Good p height width (SchoofModularProductWork.budget height initial.length width) actual.ll ∧
    Good p height width (SchoofModularProductWork.budget height initial.length width) actual.yy ∧
    Good p height width (missBudget height initial.length width+2) actual.loaded ∧
    Good p height width (SchoofModularProductWork.budget height initial.length width) actual.scaled ∧
    Good p height width (SchoofModularSumWork.budget height initial.length width) actual.constant ∧
    Good p height width (SchoofModularProductWork.budget height initial.length width) actual.cross1 ∧
    Good p height width (SchoofModularProductWork.budget height initial.length width) actual.cross2 ∧
    Good p height width (SchoofModularSumWork.budget height initial.length width) actual.linear := by
  let actual := trace csharp p initial cubic left right state
  have ll := multiply_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    left.1 right.1 state hl.1 hr.1 valid
  have yy := multiply_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    left.2 right.2 actual.ll.state hl.2 hr.2 ll.2.1
  have loaded := load_bounded csharp p height width (by omega) within initial cubic degreeBound cubicBound actual.yy.state yy.2.1
  have loadCost := load_cost_bound csharp p height width oneLt within initial cubic initialValid degreeBound widthPositive cubicBound actual.yy.state yy.2.1
  have optional : (if actual.yy.state.cubic.isSome then 2 else missBudget height initial.length width) ≤ missBudget height initial.length width+2 := by
    split <;> omega
  have scaled := multiply_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    actual.yy.value actual.loaded.value actual.loaded.state yy.1 loaded.1 loaded.2
  have constant := add_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    actual.ll.value actual.scaled.value actual.scaled.state ll.1 scaled.1 scaled.2.1
  have cross1 := multiply_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    left.1 right.2 actual.constant.state hl.1 hr.2 constant.2.1
  have cross2 := multiply_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    left.2 right.1 actual.cross1.state hl.2 hr.1 cross1.2.1
  have linear := add_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    actual.cross1.value actual.cross2.value actual.cross2.state cross1.1 cross2.1 cross2.2.1
  exact ⟨ll,yy,⟨loaded.1,loaded.2,loadCost.trans optional⟩,scaled,constant,cross1,cross2,linear⟩

def unitBudget (height degree width : Nat) : Nat :=
  5*SchoofModularProductWork.budget height degree width+2*SchoofModularSumWork.budget height degree width+12

theorem step_bounded (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0<width) (cubicBound : Bounded height width cubic)
    (left right : Value) (state : State) (hl : BoundedValue height width left) (hr : BoundedValue height width right)
    (valid : BoundedState p height width state) :
    BoundedValue height width (step csharp p initial cubic left right state).value ∧
      BoundedState p height width (step csharp p initial cubic left right state).state := by
  obtain ⟨ll,yy,loaded,scaled,constant,cross1,cross2,linear⟩ :=
    trace_bounded csharp p height width oneLt within initial cubic initialValid degreeBound widthPositive cubicBound left right state hl hr valid
  exact ⟨⟨constant.1,linear.1⟩,linear.2.1⟩

theorem step_potential (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0<width) (cubicBound : Bounded height width cubic)
    (left right : Value) (state : State) (hl : BoundedValue height width left) (hr : BoundedValue height width right)
    (valid : BoundedState p height width state) :
    (step csharp p initial cubic left right state).cost+
        potential height initial.length width (step csharp p initial cubic left right state).state ≤
      unitBudget height initial.length width+potential height initial.length width state := by
  let actual := trace csharp p initial cubic left right state
  obtain ⟨ll,yy,loaded,scaled,constant,cross1,cross2,linear⟩ :=
    trace_bounded csharp p height width oneLt within initial cubic initialValid degreeBound widthPositive cubicBound left right state hl hr valid
  have loadWork := load_potential csharp p height width oneLt within initial cubic initialValid degreeBound widthPositive
    cubicBound actual.yy.state yy.2.1
  have before : potential height initial.length width actual.yy.state=potential height initial.length width state := rfl
  have after : potential height initial.length width actual.linear.state=potential height initial.length width actual.loaded.state := rfl
  change actual.ll.cost+actual.yy.cost+actual.loaded.cost+actual.scaled.cost+
    actual.constant.cost+actual.cross1.cost+actual.cross2.cost+actual.linear.cost+10+
    potential height initial.length width actual.linear.state ≤ _
  change actual.loaded.cost+potential height initial.length width actual.loaded.state ≤
    2+potential height initial.length width actual.yy.state at loadWork
  rw [before] at loadWork
  rw [after]
  unfold unitBudget
  have a := ll.2.2
  have b := yy.2.2
  have c := scaled.2.2
  have d := constant.2.2
  have e := cross1.2.2
  have f := cross2.2.2
  have g := linear.2.2
  dsimp only [actual] at *
  omega

theorem step_closed (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0<width) (cubicBound : Bounded height width cubic)
    (left right : Value) (state : State) (hl : BoundedValue height width left) (hr : BoundedValue height width right)
    (valid : BoundedState p height width state) :
    BoundedValue height width (step csharp p initial cubic left right state).value ∧
      BoundedState p height width (step csharp p initial cubic left right state).state ∧
      (step csharp p initial cubic left right state).cost+
          potential height initial.length width (step csharp p initial cubic left right state).state ≤
        unitBudget height initial.length width+potential height initial.length width state := by
  have bounded := step_bounded csharp p height width oneLt within initial cubic initialValid degreeBound widthPositive cubicBound left right state hl hr valid
  exact ⟨bounded.1,bounded.2,step_potential csharp p height width oneLt within initial cubic initialValid degreeBound widthPositive cubicBound left right state hl hr valid⟩

theorem step_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (left right : Value) (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (step csharp p initial cubic left right state).state := by
  let actual := trace csharp p initial cubic left right state
  have ll := multiply_correct csharp p initial cubic left.1 right.1 state correct
  have yy := multiply_correct csharp p initial cubic left.2 right.2 actual.ll.state ll
  have loaded := load_correct csharp p initial cubic initialValid actual.yy.state yy
  have scaled := multiply_correct csharp p initial cubic actual.yy.value actual.loaded.value actual.loaded.state loaded
  have constant := add_correct csharp p initial cubic actual.ll.value actual.scaled.value actual.scaled.state scaled
  have cross1 := multiply_correct csharp p initial cubic left.1 right.2 actual.constant.state constant
  have cross2 := multiply_correct csharp p initial cubic left.2 right.1 actual.cross1.state cross1
  exact add_correct csharp p initial cubic actual.cross1.value actual.cross2.value actual.cross2.state cross2

def manual (p : Nat) (initial cubic : List Int) (left right : Value) : Value :=
  (SchoofModularSumWork.manual p initial
      (SchoofModularProductWork.manual p initial left.1 right.1)
      (SchoofModularProductWork.manual p initial
        (SchoofModularProductWork.manual p initial left.2 right.2) (SchoofCubicCacheWork.manual p initial cubic)),
    SchoofModularSumWork.manual p initial
      (SchoofModularProductWork.manual p initial left.1 right.2)
      (SchoofModularProductWork.manual p initial left.2 right.1))

theorem value_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (left right : Value) (state : State) (correct : Correct p initial cubic state) :
    (step csharp p initial cubic left right state).value=manual p initial cubic left right := by
  let actual := trace csharp p initial cubic left right state
  have ll := multiply_correct csharp p initial cubic left.1 right.1 state correct
  have yy := multiply_correct csharp p initial cubic left.2 right.2 actual.ll.state ll
  have loaded := load_correct csharp p initial cubic initialValid actual.yy.state yy
  have scaled := multiply_correct csharp p initial cubic actual.yy.value actual.loaded.value actual.loaded.state loaded
  have constant := add_correct csharp p initial cubic actual.ll.value actual.scaled.value actual.scaled.state scaled
  have cross1 := multiply_correct csharp p initial cubic left.1 right.2 actual.constant.state constant
  have cross2 := multiply_correct csharp p initial cubic left.2 right.1 actual.cross1.state cross1
  have llValue := multiply_manual csharp p initial cubic left.1 right.1 initialValid state correct
  have yyValue := multiply_manual csharp p initial cubic left.2 right.2 initialValid actual.ll.state ll
  have fValue := load_manual csharp p initial cubic initialValid actual.yy.state yy
  have scaledValue := multiply_manual csharp p initial cubic actual.yy.value actual.loaded.value initialValid actual.loaded.state loaded
  have constantValue := add_manual csharp p initial cubic actual.ll.value actual.scaled.value initialValid actual.scaled.state scaled
  have cross1Value := multiply_manual csharp p initial cubic left.1 right.2 initialValid actual.constant.state constant
  have cross2Value := multiply_manual csharp p initial cubic left.2 right.1 initialValid actual.cross1.state cross1
  have linearValue := add_manual csharp p initial cubic actual.cross1.value actual.cross2.value initialValid actual.cross2.state cross2
  change (actual.constant.value,actual.linear.value)=_
  change actual.ll.value=SchoofModularProductWork.manual p initial left.1 right.1 at llValue
  change actual.yy.value=SchoofModularProductWork.manual p initial left.2 right.2 at yyValue
  change actual.loaded.value=SchoofCubicCacheWork.manual p initial cubic at fValue
  change actual.scaled.value=SchoofModularProductWork.manual p initial actual.yy.value actual.loaded.value at scaledValue
  change actual.constant.value=SchoofModularSumWork.manual p initial actual.ll.value actual.scaled.value at constantValue
  change actual.cross1.value=SchoofModularProductWork.manual p initial left.1 right.2 at cross1Value
  change actual.cross2.value=SchoofModularProductWork.manual p initial left.2 right.1 at cross2Value
  change actual.linear.value=SchoofModularSumWork.manual p initial actual.cross1.value actual.cross2.value at linearValue
  rw [constantValue,linearValue,llValue,scaledValue,cross1Value,cross2Value,yyValue,fValue]
  rfl

theorem step_ready (csharp : Bool) (p : Nat) (initial cubic : List Int) (left right : Value) (state : State) :
    (step csharp p initial cubic left right state).state.cubic.isSome=true := by
  let actual := trace csharp p initial cubic left right state
  have after : (step csharp p initial cubic left right state).state.cubic=actual.loaded.state.cubic := rfl
  rw [after]
  change (load csharp p initial cubic actual.yy.state).state.cubic.isSome=true
  rw [load_ready]
  rfl

end Cryptopals.SchoofPairProductWork
