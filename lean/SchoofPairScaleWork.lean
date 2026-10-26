import SchoofPairLinearWork

set_option autoImplicit false

/-! Native scalar multiplication deliberately invokes the whole pair
product, retaining all five products, both sums and the cubic read. -/
namespace Cryptopals.SchoofPairScaleWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofCubicCacheWork SchoofPairLinearWork

def constant (p : Nat) (scalar : Int) : SchoofPairProductWork.Value := ([scalar%(p:Int)],[])

theorem constant_bounded (p height width : Nat) (positive : 0<p) (within : p<2^height)
    (widthPositive : 0<width) (scalar : Int) :
    SchoofPairProductWork.BoundedValue height width (constant p scalar) := by
  change Bounded height width [scalar%(p:Int)] ∧ Bounded height width []
  refine ⟨canonical_bounded p height width within _ ?_ ?_,⟨by simp,by simp⟩⟩
  · intro value member
    rw [List.mem_singleton.mp member]
    exact modulo_cell p positive scalar
  · simp only [List.length_singleton]
    omega

theorem product_normalized (csharp : Bool) (p : Nat) (positive : 0<p)
    (initial cubic : List Int) (left right : SchoofPairProductWork.Value) (state : State) :
    Normalized p (SchoofPairProductWork.step csharp p initial cubic left right state).value := by
  let actual := SchoofPairProductWork.trace csharp p initial cubic left right state
  constructor
  · change normalizeFieldArray p actual.constant.value=actual.constant.value
    exact SchoofModularSumWork.value_canonical csharp p positive initial actual.ll.value actual.scaled.value actual.scaled.state.cache
  · change normalizeFieldArray p actual.linear.value=actual.linear.value
    exact SchoofModularSumWork.value_canonical csharp p positive initial actual.cross1.value actual.cross2.value actual.cross2.state.cache

def step (csharp : Bool) (p : Nat) (initial cubic : List Int) (value : SchoofPairProductWork.Value)
    (scalar : Int) (state : State) : SchoofPairLinearWork.Result :=
  let actual := SchoofPairProductWork.step csharp p initial cubic value (constant p scalar) state
  ⟨actual.value,actual.state,actual.cost+SchoofSchoolbookWork.charge scalar p+6⟩

def budget (height inputHeight degree width : Nat) : Nat :=
  SchoofPairProductWork.unitBudget height degree width+(inputHeight+height+1)^2+6

theorem step_closed (csharp : Bool) (p height inputHeight width : Nat) (oneLt : 1<p)
    (within : p<2^height) (initial cubic : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (widthPositive : 0<width)
    (cubicBound : Bounded height width cubic) (value : SchoofPairProductWork.Value) (scalar : Int)
    (bounded : SchoofPairProductWork.BoundedValue height width value) (scalarBits : scalar.natAbs.size ≤ inputHeight)
    (state : State) (valid : BoundedState p height width state) :
    SchoofPairProductWork.BoundedValue height width (step csharp p initial cubic value scalar state).value ∧
    BoundedState p height width (step csharp p initial cubic value scalar state).state ∧
    Normalized p (step csharp p initial cubic value scalar state).value ∧
    (step csharp p initial cubic value scalar state).cost+
        potential height initial.length width (step csharp p initial cubic value scalar state).state ≤
      budget height inputHeight initial.length width+potential height initial.length width state := by
  have c := constant_bounded p height width (by omega) within widthPositive scalar
  have actual := SchoofPairProductWork.step_closed csharp p height width oneLt within
    initial cubic initialValid degreeBound widthPositive cubicBound value (constant p scalar) state bounded c valid
  have scalarWork := SchoofSubtractionRowWork.charge_of_sizes scalar p inputHeight height scalarBits
    (Nat.size_le.mpr within)
  refine ⟨actual.1,actual.2.1,product_normalized csharp p (by omega) initial cubic value (constant p scalar) state,?_⟩
  have work := actual.2.2
  change (SchoofPairProductWork.step csharp p initial cubic value (constant p scalar) state).cost+
    SchoofSchoolbookWork.charge scalar p+6+
    potential height initial.length width (SchoofPairProductWork.step csharp p initial cubic value (constant p scalar) state).state ≤ _
  unfold budget
  omega

theorem step_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (value : SchoofPairProductWork.Value) (scalar : Int)
    (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (step csharp p initial cubic value scalar state).state :=
  SchoofPairProductWork.step_correct csharp p initial cubic initialValid value (constant p scalar) state correct

theorem value_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (value : SchoofPairProductWork.Value) (scalar : Int)
    (state : State) (correct : Correct p initial cubic state) :
    (step csharp p initial cubic value scalar state).value=
      SchoofPairProductWork.manual p initial cubic value (constant p scalar) :=
  SchoofPairProductWork.value_manual csharp p initial cubic initialValid value (constant p scalar) state correct

theorem step_ready (csharp : Bool) (p : Nat) (initial cubic : List Int)
    (value : SchoofPairProductWork.Value) (scalar : Int) (state : State) :
    (step csharp p initial cubic value scalar state).state.cubic.isSome=true :=
  SchoofPairProductWork.step_ready csharp p initial cubic value (constant p scalar) state

end Cryptopals.SchoofPairScaleWork
