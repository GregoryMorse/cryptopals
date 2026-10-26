import SchoofSignedProductWork
import SchoofBinaryPowerWork

set_option autoImplicit false

/-! Native raw-Python/normalized-C# multiplication followed by actual
degree-96 cached reduction. Arbitrary signed operands have an explicit
height/width bound; every returned array and cache is derived. -/
namespace Cryptopals.SchoofModularProductWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofNewtonCanonicalStep SchoofSignedProductWork
open SchoofPolynomialArithmeticWork

structure Cache where
  values : List Int
  positive : 0<values.length

def Reciprocal (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (cache : Cache) : Prop :=
  (X : Polynomial (ZMod p))^cache.values.length ∣ 1-denote p ((initial++[1]).reverse)*denote p cache.values

def StateBound (p width : Nat) (cache : Cache) : Prop :=
  Canonical p cache.values ∧ cache.values.length ≤ 2*width

theorem reducer_length (csharp : Bool) (p : Nat) (initial input cache : List Int) (positive : 0<cache.length) :
    (SchoofReductionDispatchWork.execute csharp p initial input cache positive).values.length ≤ initial.length := by
  unfold SchoofReductionDispatchWork.execute
  split
  · unfold SchoofNewtonFastExecution.execute
    dsimp only
    split
    · rename_i short
      exact (normalizeFieldArray_length_le p _).trans short
    · unfold SchoofNewtonFastExecution.output
      exact (normalizeFieldArray_length_le p _).trans_eq (cells_length p initial.length _)
  · change (SchoofReductionWrapperWork.result p csharp initial input).length ≤ initial.length
    unfold SchoofReductionWrapperWork.result SchoofReductionWrapperWork.finish
    split
    · exact (normalizeFieldArray_length_le p _).trans (SchoofReductionWrapperWork.raw_result_length p csharp initial input)
    · exact (trimIntegerHighZeros_length_le _).trans (SchoofReductionWrapperWork.raw_result_length p csharp initial input)

theorem reducer_cache_limit (csharp : Bool) (p limit : Nat) (initial input cache : List Int) (positive : 0<cache.length)
    (inputBound : input.length ≤ limit) (cacheBound : cache.length ≤ limit) :
    (SchoofReductionDispatchWork.execute csharp p initial input cache positive).cache.length ≤ limit := by
  have requestedBound : SchoofReductionDispatchWork.requested csharp p initial input ≤ input.length := by
    unfold SchoofReductionDispatchWork.requested
    split
    · exact (Nat.sub_le _ _).trans (SchoofReductionWrapperWork.prepare_length p csharp input)
    · exact Nat.zero_le _
  rw [SchoofReductionDispatchWork.cache_length]
  omega

def step (csharp : Bool) (p : Nat) (initial left right : List Int) (cache : Cache) :
    SchoofBinaryPowerWork.Step (List Int) Cache :=
  let input := product csharp p left right
  let reduced := SchoofReductionDispatchWork.execute csharp p initial input cache.values cache.positive
  ⟨reduced.values,
    ⟨reduced.cache,SchoofReductionDispatchWork.cache_positive csharp p initial input cache.values cache.positive⟩,
    SchoofNewtonStepWork.productCost csharp p left right+
      SchoofReductionDispatchWork.cost csharp p initial input cache.values cache.positive+2⟩

theorem value_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (initial left right : List Int) (cache : Cache) :
    normalizeFieldArray p (step csharp p initial left right cache).value=(step csharp p initial left right cache).value :=
  SchoofReductionDispatchWork.result_canonical csharp p positive initial _ cache.values cache.positive

theorem value_cells (csharp : Bool) (p : Nat) (positive : 0<p) (initial left right : List Int) (cache : Cache) :
    Canonical p (step csharp p initial left right cache).value := by
  rw [← value_canonical csharp p positive initial left right cache]
  exact normalized_canonical p positive _

theorem value_length (csharp : Bool) (p : Nat) (initial left right : List Int) (cache : Cache) :
    (step csharp p initial left right cache).value.length ≤ initial.length :=
  reducer_length csharp p initial _ cache.values cache.positive

theorem value_bounded (csharp : Bool) (p height width : Nat) (positive : 0<p) (within : p<2^height)
    (initial left right : List Int) (cache : Cache) (degreeBound : initial.length ≤ width) :
    Bounded height width (step csharp p initial left right cache).value :=
  canonical_bounded p height width within _ (value_cells csharp p positive initial left right cache)
    ((value_length csharp p initial left right cache).trans degreeBound)

theorem state_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (initial left right : List Int)
    (cache : Cache) (valid : Canonical p cache.values) :
    Canonical p (step csharp p initial left right cache).state.values :=
  SchoofReductionDispatchWork.cache_canonical csharp p positive initial _ cache.values cache.positive valid

theorem state_limit (csharp : Bool) (p height width : Nat) (initial left right : List Int) (cache : Cache)
    (hl : Bounded height width left) (hr : Bounded height width right) (cacheBound : cache.values.length ≤ 2*width) :
    (step csharp p initial left right cache).state.values.length ≤ 2*width := by
  have rawLength := product_length_bound csharp p left right
  have leftLength := hl.1
  have rightLength := hr.1
  exact reducer_cache_limit csharp p (2*width) initial _ cache.values cache.positive (by omega) cacheBound

theorem state_bounded (csharp : Bool) (p height width : Nat) (positive : 0<p) (initial left right : List Int)
    (cache : Cache) (hl : Bounded height width left) (hr : Bounded height width right) (valid : StateBound p width cache) :
    StateBound p width (step csharp p initial left right cache).state :=
  ⟨state_canonical csharp p positive initial left right cache valid.1,
    state_limit csharp p height width initial left right cache hl hr valid.2⟩

theorem state_reciprocal (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial left right : List Int)
    (cache : Cache) (correct : Reciprocal p initial cache) :
    Reciprocal p initial (step csharp p initial left right cache).state := by
  exact SchoofReductionDispatchWork.cache_reciprocal csharp p initial _ cache.values cache.positive correct

theorem value_polynomial (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial left right : List Int)
    (cache : Cache) (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    denote p (step csharp p initial left right cache).value=
      (denote p left*denote p right) %ₘ denote p (initial++[1]) := by
  have actual := SchoofReductionDispatchWork.result_correct csharp p initial
    (product csharp p left right) cache.values cache.positive valid correct
  rw [SchoofNewtonCanonicalStep.product_denotation] at actual
  exact actual

def manual (p : Nat) (initial left right : List Int) : List Int :=
  SchoofReductionWrapperWork.result p true initial (multiplyIntegerLoops p left right)

theorem value_eq_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial left right : List Int)
    (cache : Cache) (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    (step csharp p initial left right cache).value=manual p initial left right := by
  have actual := value_polynomial csharp p initial left right cache valid correct
  have reference := SchoofReductionDispatchWork.schoolbook_correct true p initial (multiplyIntegerLoops p left right) valid
  have multiplied : denote p (multiplyIntegerLoops p left right)=denote p left*denote p right :=
    multiplyIntegerLoops_correct p left right
  rw [multiplied] at reference
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ (actual.trans reference.symm)
  simpa only [manual,value_canonical csharp p (Fact.out : Nat.Prime p).pos,
    SchoofReductionWrapperWork.result_canonical p (Fact.out : Nat.Prime p).pos] using same

def budget (height degree width : Nat) : Nat :=
  multiplicationBudget height width+
    SchoofReductionDispatchWork.budget height (convolutionBits height width) (2*width) degree (2*width)+2

theorem cost_bound (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial left right : List Int) (cache : Cache)
    (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width) (widthPositive : 0<width)
    (hl : Bounded height width left) (hr : Bounded height width right) (valid : StateBound p width cache) :
    (step csharp p initial left right cache).cost ≤ budget height initial.length width := by
  let input := product csharp p left right
  have rawLength := product_length_bound csharp p left right
  have leftLength := hl.1
  have rightLength := hr.1
  have inputBound : input.length ≤ 2*width := by dsimp only [input]; omega
  have multiplied := product_cost_bound csharp p height width within left right hl hr
  have reduced := SchoofReductionDispatchWork.cost_bound csharp p height (convolutionBits height width) (2*width)
    oneLt within initial input cache.values cache.positive initialValid valid.1 (by omega) inputBound valid.2
      (product_bits_bound csharp p height width (by omega) within left right hl hr)
  have enlarged := dispatch_budget_count_monotone height (convolutionBits height width) initial.length (2*width)
    input.length (2*width) inputBound
  change SchoofNewtonStepWork.productCost csharp p left right+
    SchoofReductionDispatchWork.cost csharp p initial input cache.values cache.positive+2 ≤ _
  unfold budget
  omega

theorem step_closed (csharp : Bool) (p height width : Nat) (oneLt : 1<p) (within : p<2^height)
    (initial : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width) (widthPositive : 0<width)
    (left right : List Int) (cache : Cache) (hl : Bounded height width left) (hr : Bounded height width right)
    (valid : StateBound p width cache) :
    Bounded height width (step csharp p initial left right cache).value ∧
      StateBound p width (step csharp p initial left right cache).state ∧
      (step csharp p initial left right cache).cost ≤ budget height initial.length width :=
  ⟨value_bounded csharp p height width (by omega) within initial left right cache degreeBound,
    state_bounded csharp p height width (by omega) initial left right cache hl hr valid,
    cost_bound csharp p height width oneLt within initial left right cache initialValid degreeBound widthPositive hl hr valid⟩

end Cryptopals.SchoofModularProductWork
