import SchoofPairPowerMeaning

set_option autoImplicit false

/-! Actual reduction and polynomial-power calls lifted into the joint
reciprocal/lazy-cubic state. All state and arithmetic work are retained. -/
namespace Cryptopals.SchoofPreparationPrimitivesWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofModularProductWork SchoofCubicCacheWork

abbrev Call := SchoofBinaryPowerWork.Step (List Int) State

def reduce (csharp : Bool) (p : Nat) (initial input : List Int) (state : State) : Call :=
  let actual := SchoofReductionDispatchWork.execute csharp p initial input state.cache.values state.cache.positive
  ⟨actual.values,⟨⟨actual.cache,SchoofReductionDispatchWork.cache_positive csharp p initial input state.cache.values state.cache.positive⟩,state.cubic⟩,
    SchoofReductionDispatchWork.cost csharp p initial input state.cache.values state.cache.positive+input.length+2⟩

def reductionBudget (height degree width : Nat) : Nat :=
  SchoofReductionDispatchWork.budget height height width degree (2*width)+width+2

theorem reduce_bounded (csharp : Bool) (p height width : Nat) (positive : 0 < p) (within : p < 2^height)
    (initial input : List Int) (degreeBound : initial.length ≤ width) (inputBound : Bounded height width input)
    (state : State) (valid : BoundedState p height width state) :
    Bounded height width (reduce csharp p initial input state).value ∧
      BoundedState p height width (reduce csharp p initial input state).state := by
  have output := canonical_bounded p height width within _
    (SchoofPolynomialArrayBounds.canonical_cells p positive _ (SchoofReductionDispatchWork.result_canonical csharp p positive initial input state.cache.values state.cache.positive))
    ((reducer_length csharp p initial input state.cache.values state.cache.positive).trans degreeBound)
  have canonical := SchoofReductionDispatchWork.cache_canonical csharp p positive initial input state.cache.values state.cache.positive valid.1.1
  have retained := reducer_cache_limit csharp p (2*width) initial input state.cache.values state.cache.positive
    (by have := inputBound.1; omega) valid.1.2
  exact ⟨output,⟨⟨canonical,retained⟩,valid.2⟩⟩

theorem reduce_canonical (csharp : Bool) (p : Nat) (positive : 0 < p) (initial input : List Int) (state : State) :
    normalizeFieldArray p (reduce csharp p initial input state).value=(reduce csharp p initial input state).value :=
  SchoofReductionDispatchWork.result_canonical csharp p positive initial input state.cache.values state.cache.positive

theorem reduce_length (csharp : Bool) (p : Nat) (initial input : List Int) (state : State) :
    (reduce csharp p initial input state).value.length ≤ initial.length :=
  reducer_length csharp p initial input state.cache.values state.cache.positive

theorem reduce_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic input : List Int)
    (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (reduce csharp p initial input state).state :=
  ⟨SchoofReductionDispatchWork.cache_reciprocal csharp p initial input state.cache.values state.cache.positive correct.1,correct.2⟩

theorem reduce_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic input : List Int)
    (initialValid : Canonical p initial) (state : State) (correct : Correct p initial cubic state) :
    (reduce csharp p initial input state).value=SchoofCubicCacheWork.manual p initial input := by
  have actual := SchoofReductionDispatchWork.result_correct csharp p initial input state.cache.values state.cache.positive initialValid correct.1
  have reference := SchoofReductionDispatchWork.schoolbook_correct true p initial input initialValid
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ (actual.trans reference.symm)
  change normalizeFieldArray p (reduce csharp p initial input state).value=normalizeFieldArray p (SchoofCubicCacheWork.manual p initial input) at same
  simpa only [SchoofCubicCacheWork.manual,reduce_canonical csharp p (Fact.out : Nat.Prime p).pos,
    SchoofReductionWrapperWork.result_canonical p (Fact.out : Nat.Prime p).pos] using same

theorem reduce_cost_bound (csharp : Bool) (p height width : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial input : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0 < width) (inputBound : Bounded height width input) (state : State) (valid : BoundedState p height width state) :
    (reduce csharp p initial input state).cost ≤ reductionBudget height initial.length width := by
  have actual := SchoofReductionDispatchWork.cost_bound csharp p height height (2*width) oneLt within
    initial input state.cache.values state.cache.positive initialValid valid.1.1 (by omega)
    (by have := inputBound.1; omega) valid.1.2 inputBound.2
  have enlarged := dispatch_budget_count_monotone height height initial.length (2*width) input.length width inputBound.1
  change SchoofReductionDispatchWork.cost csharp p initial input state.cache.values state.cache.positive+input.length+2 ≤ _
  unfold reductionBudget
  have := inputBound.1
  omega

theorem reduce_closed (csharp : Bool) (p height width : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial input : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0 < width) (inputBound : Bounded height width input) (state : State) (valid : BoundedState p height width state) :
    Bounded height width (reduce csharp p initial input state).value ∧
      BoundedState p height width (reduce csharp p initial input state).state ∧
      (reduce csharp p initial input state).cost ≤ reductionBudget height initial.length width := by
  have bounded := reduce_bounded csharp p height width (by omega) within initial input degreeBound inputBound state valid
  exact ⟨bounded.1,bounded.2,reduce_cost_bound csharp p height width oneLt within initial input initialValid degreeBound widthPositive inputBound state valid⟩

theorem reduce_potential (csharp : Bool) (p height degree width : Nat) (initial input : List Int) (state : State) :
    potential height degree width (reduce csharp p initial input state).state=potential height degree width state := rfl

theorem short_preserves_cache (csharp : Bool) (p : Nat) (initial input : List Int) (state : State)
    (short : input.length ≤ 96) : (reduce csharp p initial input state).state.cache=state.cache := by
  have same : (SchoofReductionDispatchWork.execute csharp p initial input state.cache.values state.cache.positive).cache=state.cache.values := by
    by_cases small : initial.length < 96
    · exact SchoofReductionDispatchWork.small_retains_cache csharp p initial input state.cache.values state.cache.positive small
    · have prepared := SchoofReductionWrapperWork.prepare_length p csharp input
      unfold SchoofReductionDispatchWork.execute
      rw [ite_eq_left (by omega)]
      unfold SchoofNewtonFastExecution.execute
      dsimp only
      rw [ite_eq_left (by omega)]
  have extensional : ∀ left right : Cache, left.values=right.values → left=right := by
    intro left right equality
    cases left
    cases right
    cases equality
    rfl
  exact extensional _ _ same

def power (csharp : Bool) (p : Nat) (initial : List Int) (input : List Int) (exponent : Nat) (state : State) : Call :=
  let actual := SchoofCachedPowerWork.power csharp p initial exponent input state.cache
  ⟨actual.value,⟨actual.state,state.cubic⟩,SchoofCachedPowerWork.cost csharp p initial exponent input state.cache⟩

theorem power_cubic (csharp : Bool) (p : Nat) (initial input : List Int) (exponent : Nat) (state : State) :
    (power csharp p initial input exponent state).state.cubic=state.cubic := rfl

theorem power_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic input : List Int)
    (exponent : Nat) (state : State) (correct : Correct p initial cubic state) :
    Correct p initial cubic (power csharp p initial input exponent state).state :=
  ⟨SchoofCachedPowerWork.state_reciprocal csharp p initial exponent input state.cache correct.1,correct.2⟩

theorem power_closed (csharp : Bool) (p height width exponentBits : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial input : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width)
    (widthPositive : 0 < width) (inputBound : Bounded height width input) (exponent : Nat) (exponentBound : exponent.size ≤ exponentBits)
    (state : State) (valid : BoundedState p height width state) :
    Bounded height width (power csharp p initial input exponent state).value ∧
      BoundedState p height width (power csharp p initial input exponent state).state ∧
      (power csharp p initial input exponent state).cost ≤ SchoofCachedPowerWork.budget height initial.length width exponentBits := by
  have actual := SchoofCachedPowerWork.bounded_cost csharp p height width exponentBits oneLt within initial initialValid
    degreeBound widthPositive exponent exponentBound input inputBound state.cache valid.1
  exact ⟨actual.1,⟨actual.2.2.1,valid.2⟩,SchoofCachedPowerWork.cost_bound csharp p height width exponentBits oneLt within initial initialValid
    degreeBound widthPositive exponent exponentBound input inputBound state.cache valid.1⟩

def manualPower (p : Nat) (initial input : List Int) (exponent : Nat) : List Int :=
  SchoofSourceBinaryPower.loop (SchoofModularProductWork.manual p initial) exponent [1] input

theorem power_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic input : List Int)
    (initialValid : Canonical p initial) (exponent : Nat) (state : State) (correct : Correct p initial cubic state) :
    (power csharp p initial input exponent state).value=manualPower p initial input exponent :=
  SchoofCachedPowerWork.erases csharp p initial initialValid exponent input state.cache correct.1

theorem power_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int)
    (exponent : Nat) (state : State) :
    normalizeFieldArray p (power csharp p initial input exponent state).value=(power csharp p initial input exponent state).value :=
  SchoofCachedPowerWork.value_normalized csharp p initial exponent input state.cache

theorem power_length (csharp : Bool) (p : Nat) (initial input : List Int) (exponent : Nat) (positiveDegree : 0 < initial.length)
    (state : State) : (power csharp p initial input exponent state).value.length ≤ initial.length :=
  SchoofCachedPowerWork.value_length csharp p initial positiveDegree exponent input state.cache

theorem power_potential (csharp : Bool) (p height degree width : Nat) (initial input : List Int) (exponent : Nat) (state : State) :
    potential height degree width (power csharp p initial input exponent state).state=potential height degree width state := rfl

end Cryptopals.SchoofPreparationPrimitivesWork
