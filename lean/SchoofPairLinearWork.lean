import SchoofPairProductWork
import SchoofCanonicalNegationWork

set_option autoImplicit false

/-! Pair addition, native negation and subtraction. The actual polynomial
reducer cache is threaded; these operations never fill the lazy cubic. -/
namespace Cryptopals.SchoofPairLinearWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofCubicCacheWork

abbrev Value := SchoofPairProductWork.Value
abbrev Result := SchoofBinaryPowerWork.Step Value State

def Normalized (p : Nat) (value : Value) : Prop :=
  normalizeFieldArray p value.1=value.1 ∧ normalizeFieldArray p value.2=value.2

def addStep (csharp : Bool) (p : Nat) (initial : List Int) (left right : Value) (state : State) : Result :=
  let first := SchoofCubicCacheWork.add csharp p initial left.1 right.1 state
  let second := SchoofCubicCacheWork.add csharp p initial left.2 right.2 first.state
  ⟨(first.value,second.value),second.state,first.cost+second.cost+4⟩

def addBudget (height degree width : Nat) : Nat :=
  2*SchoofModularSumWork.budget height degree width+4

theorem add_closed (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0<width) (left right : Value) (state : State)
    (hl : SchoofPairProductWork.BoundedValue height width left)
    (hr : SchoofPairProductWork.BoundedValue height width right)
    (valid : BoundedState p height width state) :
    SchoofPairProductWork.BoundedValue height width (addStep csharp p initial left right state).value ∧
    BoundedState p height width (addStep csharp p initial left right state).state ∧
    (addStep csharp p initial left right state).cost ≤ addBudget height initial.length width := by
  let first := SchoofCubicCacheWork.add csharp p initial left.1 right.1 state
  have head := SchoofCubicCacheWork.add_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    left.1 right.1 state hl.1 hr.1 valid
  have tail := SchoofCubicCacheWork.add_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    left.2 right.2 first.state hl.2 hr.2 head.2.1
  refine ⟨⟨head.1,tail.1⟩,tail.2.1,?_⟩
  change first.cost+(SchoofCubicCacheWork.add csharp p initial left.2 right.2 first.state).cost+4 ≤ _
  unfold addBudget
  have ha := head.2.2
  have hb := tail.2.2
  dsimp only [first] at *
  omega

theorem add_normalized (csharp : Bool) (p : Nat) (positive : 0<p)
    (initial : List Int) (left right : Value) (state : State) :
    Normalized p (addStep csharp p initial left right state).value := by
  constructor
  · exact SchoofModularSumWork.value_canonical csharp p positive initial left.1 right.1 state.cache
  · exact SchoofModularSumWork.value_canonical csharp p positive initial left.2 right.2
      (SchoofCubicCacheWork.add csharp p initial left.1 right.1 state).state.cache

theorem add_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (left right : Value) (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (addStep csharp p initial left right state).state := by
  have head := SchoofCubicCacheWork.add_correct csharp p initial cubic left.1 right.1 state correct
  exact SchoofCubicCacheWork.add_correct csharp p initial cubic left.2 right.2 _ head

def manualAdd (p : Nat) (initial : List Int) (left right : Value) : Value :=
  (SchoofModularSumWork.manual p initial left.1 right.1,
   SchoofModularSumWork.manual p initial left.2 right.2)

theorem add_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (left right : Value) (state : State)
    (correct : Correct p initial cubic state) :
    (addStep csharp p initial left right state).value=manualAdd p initial left right := by
  have head := SchoofCubicCacheWork.add_correct csharp p initial cubic left.1 right.1 state correct
  exact Prod.ext
    (SchoofCubicCacheWork.add_manual csharp p initial cubic left.1 right.1 initialValid state correct)
    (SchoofCubicCacheWork.add_manual csharp p initial cubic left.2 right.2 initialValid _ head)

def negStep (csharp : Bool) (p : Nat) (value : Value) (state : State) : Result :=
  ⟨(SchoofCanonicalNegationWork.host csharp p value.1,SchoofCanonicalNegationWork.host csharp p value.2),
    state,SchoofCanonicalNegationWork.cost csharp p value.1+
      SchoofCanonicalNegationWork.cost csharp p value.2+4⟩

def negBudget (height width : Nat) : Nat := 2*SchoofCanonicalNegationWork.budget height width+4

theorem neg_closed (csharp : Bool) (p height width : Nat) (positive : 0<p) (within : p<2^height)
    (value : Value) (state : State) (normalized : Normalized p value)
    (bounded : SchoofPairProductWork.BoundedValue height width value) :
    SchoofPairProductWork.BoundedValue height width (negStep csharp p value state).value ∧
    Normalized p (negStep csharp p value state).value ∧
    (negStep csharp p value state).cost ≤ negBudget height width := by
  have a := SchoofCanonicalNegationWork.cost_bound csharp p height width within value.1
    (SchoofPolynomialArrayBounds.canonical_cells p positive value.1 normalized.1) bounded.1.1
  have b := SchoofCanonicalNegationWork.cost_bound csharp p height width within value.2
    (SchoofPolynomialArrayBounds.canonical_cells p positive value.2 normalized.2) bounded.2.1
  refine ⟨⟨SchoofCanonicalNegationWork.host_bounded csharp p height width positive within value.1 normalized.1 bounded.1.1,
      SchoofCanonicalNegationWork.host_bounded csharp p height width positive within value.2 normalized.2 bounded.2.1⟩,
    ⟨SchoofCanonicalNegationWork.host_normalized csharp p positive value.1 normalized.1,
      SchoofCanonicalNegationWork.host_normalized csharp p positive value.2 normalized.2⟩,?_⟩
  unfold negStep negBudget
  dsimp only
  omega

theorem neg_manual (csharp : Bool) (p : Nat) (positive : 0<p) (value : Value) (state : State)
    (normalized : Normalized p value) :
    (negStep csharp p value state).value=(sourceIntegerNeg p value.1,sourceIntegerNeg p value.2) :=
  Prod.ext (SchoofCanonicalNegationWork.host_eq_source csharp p positive value.1 normalized.1)
    (SchoofCanonicalNegationWork.host_eq_source csharp p positive value.2 normalized.2)

def subStep (csharp : Bool) (p : Nat) (initial : List Int) (left right : Value) (state : State) : Result :=
  let negative := negStep csharp p right state
  let actual := addStep csharp p initial left negative.value negative.state
  ⟨actual.value,actual.state,negative.cost+actual.cost+2⟩

def subBudget (height degree width : Nat) : Nat := negBudget height width+addBudget height degree width+2

theorem sub_closed (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0<width) (left right : Value) (state : State)
    (hl : SchoofPairProductWork.BoundedValue height width left)
    (hr : SchoofPairProductWork.BoundedValue height width right) (rightNormalized : Normalized p right)
    (valid : BoundedState p height width state) :
    SchoofPairProductWork.BoundedValue height width (subStep csharp p initial left right state).value ∧
    BoundedState p height width (subStep csharp p initial left right state).state ∧
    Normalized p (subStep csharp p initial left right state).value ∧
    (subStep csharp p initial left right state).cost ≤ subBudget height initial.length width := by
  let negative := negStep csharp p right state
  have neg := neg_closed csharp p height width (by omega) within right state rightNormalized hr
  have added := add_closed csharp p height width oneLt within initial initialValid degreeBound widthPositive
    left negative.value negative.state hl neg.1 valid
  refine ⟨added.1,added.2.1,add_normalized csharp p (by omega) initial left negative.value negative.state,?_⟩
  change negative.cost+(addStep csharp p initial left negative.value negative.state).cost+2 ≤ _
  have a := neg.2.2
  change negative.cost ≤ negBudget height width at a
  have b := added.2.2
  unfold subBudget
  omega

theorem sub_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (left right : Value) (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (subStep csharp p initial left right state).state :=
  add_correct csharp p initial cubic left (negStep csharp p right state).value state correct

theorem sub_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int)
    (initialValid : Canonical p initial) (left right : Value) (state : State)
    (normalized : Normalized p right) (correct : Correct p initial cubic state) :
    (subStep csharp p initial left right state).value=
      manualAdd p initial left (sourceIntegerNeg p right.1,sourceIntegerNeg p right.2) := by
  have added := add_manual csharp p initial cubic initialValid left (negStep csharp p right state).value state correct
  rw [neg_manual csharp p (Fact.out : Nat.Prime p).pos right state normalized] at added
  change (addStep csharp p initial left (negStep csharp p right state).value state).value=_
  rw [neg_manual csharp p (Fact.out : Nat.Prime p).pos right state normalized]
  exact added

theorem add_potential (csharp : Bool) (p height degree width : Nat) (initial : List Int)
    (left right : Value) (state : State) :
    potential height degree width (addStep csharp p initial left right state).state=potential height degree width state := rfl

theorem neg_state (csharp : Bool) (p : Nat) (value : Value) (state : State) :
    (negStep csharp p value state).state=state := rfl

theorem sub_potential (csharp : Bool) (p height degree width : Nat) (initial : List Int)
    (left right : Value) (state : State) :
    potential height degree width (subStep csharp p initial left right state).state=potential height degree width state := rfl

end Cryptopals.SchoofPairLinearWork
