import SEAQuotientReductionWork

set_option autoImplicit false

/-! The two actual generic-adapter products. The CSharp route normalizes
its convolution and performs ordinary division; Python projects the raw
convolution through its retained reciprocal cache. All operands and cache
sizes are bounded from original degree/height arguments. -/
namespace Cryptopals.SEAQuotientProductWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofModularProductWork SchoofPolynomialArithmeticWork

noncomputable def step (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) : SchoofBinaryPowerWork.Step (List Int) Cache :=
  let input := SchoofNewtonCanonicalStep.product csharp p left right
  let reduced := SEAQuotientReductionWork.execute csharp p initial input cache
  ⟨reduced.value,reduced.state,SchoofNewtonStepWork.productCost csharp p left right+reduced.cost+2⟩

def budget (csharp : Bool) (height degree width : Nat) : Nat :=
  multiplicationBudget height width+
    SEAQuotientReductionWork.budget csharp height (convolutionBits height width) (2*width) degree (2*width)+2

theorem value_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) :
    normalizeFieldArray p (step csharp p initial left right cache).value=
      (step csharp p initial left right cache).value :=
  SEAQuotientReductionWork.value_normalized csharp p initial _ cache

theorem value_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) :
    (step csharp p initial left right cache).value.length ≤ initial.length :=
  SEAQuotientReductionWork.value_length csharp p initial _ cache

theorem csharp_state_fixed (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) :
    (step true p initial left right cache).state=cache := rfl

theorem value_bounded (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial left right : List Int) (cache : Cache)
    (degree : initial.length ≤ width) :
    Bounded height width (step csharp p initial left right cache).value :=
  SEAQuotientReductionWork.value_bounded csharp p height width within initial _ cache degree

theorem cache_bounded (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache)
    (hl : Bounded height width left) (hr : Bounded height width right)
    (valid : StateBound p width cache) :
    StateBound p width (step csharp p initial left right cache).state := by
  have length := product_length_bound csharp p left right
  have a := hl.1
  have b := hr.1
  exact SEAQuotientReductionWork.cache_bounded csharp p (2*width) initial _ cache valid.1 (by omega) valid.2

theorem reciprocal_preserved (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) (correct : Reciprocal p initial cache) :
    Reciprocal p initial (step csharp p initial left right cache).state :=
  SEAQuotientReductionWork.reciprocal_preserved csharp p initial _ cache correct

theorem value_polynomial (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache)
    (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    denote p (step csharp p initial left right cache).value=
      (denote p left*denote p right) % denote p (initial++[1]) := by
  have reduction := SEAQuotientReductionWork.value_polynomial csharp p initial
    (SchoofNewtonCanonicalStep.product csharp p left right) cache valid correct
  rw [SchoofNewtonCanonicalStep.product_denotation] at reduction
  exact reduction

theorem host_values_agree (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (leftCache rightCache : Cache)
    (valid : Canonical p initial) (leftCorrect : Reciprocal p initial leftCache)
    (rightCorrect : Reciprocal p initial rightCache) :
    (step false p initial left right leftCache).value=(step true p initial left right rightCache).value := by
  have polynomial := (value_polynomial false p initial left right leftCache valid leftCorrect).trans
    (value_polynomial true p initial left right rightCache valid rightCorrect).symm
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  simpa only [value_normalized] using same

theorem complete_cost (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial left right : List Int) (cache : Cache)
    (valid : Canonical p initial) (degree : initial.length ≤ width) (positive : 0 < width)
    (hl : Bounded height width left) (hr : Bounded height width right)
    (cacheValid : StateBound p width cache) :
    (step csharp p initial left right cache).cost ≤ budget csharp height initial.length width := by
  let input := SchoofNewtonCanonicalStep.product csharp p left right
  have length := product_length_bound csharp p left right
  have a := hl.1
  have b := hr.1
  have inputBound : input.length ≤ 2*width := by dsimp only [input]; omega
  have product := product_cost_bound csharp p height width within left right hl hr
  have reduction := SEAQuotientReductionWork.complete_cost csharp p height
    (convolutionBits height width) (2*width) within initial input cache valid cacheValid.1
    (by omega) inputBound cacheValid.2
    (product_bits_bound csharp p height width (Fact.out : Nat.Prime p).pos within left right hl hr)
  have enlarged := SEAQuotientReductionWork.budget_count_mono csharp height (convolutionBits height width)
    initial.length (2*width) input.length (2*width) inputBound
  change SchoofNewtonStepWork.productCost csharp p left right+
    (SEAQuotientReductionWork.execute csharp p initial input cache).cost+2 ≤ _
  unfold budget
  omega

theorem step_closed (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial : List Int) (valid : Canonical p initial)
    (degree : initial.length ≤ width) (positive : 0 < width)
    (left right : List Int) (cache : Cache) (hl : Bounded height width left)
    (hr : Bounded height width right) (cacheValid : StateBound p width cache) :
    Bounded height width (step csharp p initial left right cache).value ∧
      StateBound p width (step csharp p initial left right cache).state ∧
      (step csharp p initial left right cache).cost ≤ budget csharp height initial.length width :=
  ⟨value_bounded csharp p height width within initial left right cache degree,
    cache_bounded csharp p height width initial left right cache hl hr cacheValid,
    complete_cost csharp p height width within initial left right cache valid degree positive hl hr cacheValid⟩

end Cryptopals.SEAQuotientProductWork
