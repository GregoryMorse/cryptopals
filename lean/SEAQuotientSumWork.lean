import SEAQuotientProductWork
import SchoofCanonicalNegationWork
import SchoofModularSumWork

set_option autoImplicit false

/-! Padded quotient addition and actual negate-then-add subtraction.
The intermediate CSharp sum is normalized before ordinary division;
Python reduces its raw signed sum. No additive operand is re-evaluated. -/
namespace Cryptopals.SEAQuotientSumWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofModularProductWork SchoofPolynomialArithmeticWork

noncomputable def add (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) : SchoofBinaryPowerWork.Step (List Int) Cache :=
  let input := SchoofModularSumWork.input csharp p left right
  let reduced := SEAQuotientReductionWork.execute csharp p initial input cache
  ⟨reduced.value,reduced.state,SchoofModularSumWork.preparationCost csharp p left right+reduced.cost+2⟩

def addBudget (csharp : Bool) (height degree width : Nat) : Nat :=
  SchoofModularSumWork.preparationBudget height width+
    SEAQuotientReductionWork.budget csharp height (height+1) width degree (2*width)+2

noncomputable def sub (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) : SchoofBinaryPowerWork.Step (List Int) Cache :=
  let negative := SchoofCanonicalNegationWork.host csharp p right
  let summed := add csharp p initial left negative cache
  ⟨summed.value,summed.state,SchoofCanonicalNegationWork.cost csharp p right+summed.cost+2⟩

def subBudget (csharp : Bool) (height degree width : Nat) : Nat :=
  SchoofCanonicalNegationWork.budget height width+addBudget csharp height degree width+2

theorem add_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) :
    normalizeFieldArray p (add csharp p initial left right cache).value=
      (add csharp p initial left right cache).value :=
  SEAQuotientReductionWork.value_normalized csharp p initial _ cache

theorem add_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) :
    (add csharp p initial left right cache).value.length ≤ initial.length :=
  SEAQuotientReductionWork.value_length csharp p initial _ cache

theorem add_bounded (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial left right : List Int) (cache : Cache)
    (degree : initial.length ≤ width) :
    Bounded height width (add csharp p initial left right cache).value :=
  SEAQuotientReductionWork.value_bounded csharp p height width within initial _ cache degree

theorem add_cache_bounded (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache)
    (hl : Bounded height width left) (hr : Bounded height width right)
    (valid : StateBound p width cache) :
    StateBound p width (add csharp p initial left right cache).state := by
  have length := SchoofModularSumWork.input_length csharp p left right
  have a := hl.1
  have b := hr.1
  exact SEAQuotientReductionWork.cache_bounded csharp p (2*width) initial _ cache valid.1 (by omega) valid.2

theorem add_reciprocal (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) (correct : Reciprocal p initial cache) :
    Reciprocal p initial (add csharp p initial left right cache).state :=
  SEAQuotientReductionWork.reciprocal_preserved csharp p initial _ cache correct

theorem add_polynomial (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache)
    (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    denote p (add csharp p initial left right cache).value=
      (denote p left+denote p right) % denote p (initial++[1]) := by
  have reduction := SEAQuotientReductionWork.value_polynomial csharp p initial
    (SchoofModularSumWork.input csharp p left right) cache valid correct
  rw [SchoofModularSumWork.input_polynomial] at reduction
  exact reduction

theorem add_complete_cost (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial left right : List Int) (cache : Cache)
    (valid : Canonical p initial) (degree : initial.length ≤ width) (positive : 0 < width)
    (hl : Bounded height width left) (hr : Bounded height width right)
    (cacheValid : StateBound p width cache) :
    (add csharp p initial left right cache).cost ≤ addBudget csharp height initial.length width := by
  let input := SchoofModularSumWork.input csharp p left right
  have length := SchoofModularSumWork.input_length csharp p left right
  have a := hl.1
  have b := hr.1
  have inputBound : input.length ≤ width := by dsimp only [input]; omega
  have preparation := SchoofModularSumWork.preparation_cost_bound csharp p height width within left right hl hr
  have reduction := SEAQuotientReductionWork.complete_cost csharp p height (height+1) (2*width)
    within initial input cache valid cacheValid.1 (by omega) (by omega) cacheValid.2
    (SchoofModularSumWork.input_bits csharp p height width (Fact.out : Nat.Prime p).pos within left right hl hr)
  have enlarged := SEAQuotientReductionWork.budget_count_mono csharp height (height+1)
    initial.length (2*width) input.length width inputBound
  change SchoofModularSumWork.preparationCost csharp p left right+
    (SEAQuotientReductionWork.execute csharp p initial input cache).cost+2 ≤ _
  unfold addBudget
  omega

theorem sub_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) :
    normalizeFieldArray p (sub csharp p initial left right cache).value=
      (sub csharp p initial left right cache).value :=
  add_normalized csharp p initial left (SchoofCanonicalNegationWork.host csharp p right) cache

theorem sub_bounded (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial left right : List Int) (cache : Cache)
    (degree : initial.length ≤ width) :
    Bounded height width (sub csharp p initial left right cache).value :=
  add_bounded csharp p height width within initial left (SchoofCanonicalNegationWork.host csharp p right) cache degree

theorem sub_polynomial (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial left right : List Int) (cache : Cache) (rightNormalized : normalizeFieldArray p right=right)
    (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    denote p (sub csharp p initial left right cache).value=
      (denote p left-denote p right) % denote p (initial++[1]) := by
  have reduction := add_polynomial csharp p initial left (SchoofCanonicalNegationWork.host csharp p right) cache valid correct
  have negative : denote p (SchoofCanonicalNegationWork.host csharp p right)= -denote p right := by
    rw [SchoofCanonicalNegationWork.host_eq_source csharp p (Fact.out : Nat.Prime p).pos right rightNormalized]
    exact sourceIntegerNeg_correct p right
  rw [negative] at reduction
  change denote p (add csharp p initial left (SchoofCanonicalNegationWork.host csharp p right) cache).value=_
  simpa only [sub_eq_add_neg] using reduction

theorem sub_complete_cost (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial left right : List Int) (cache : Cache)
    (valid : Canonical p initial) (degree : initial.length ≤ width) (positive : 0 < width)
    (hl : Bounded height width left) (rightNormalized : normalizeFieldArray p right=right)
    (rightLength : right.length ≤ width) (cacheValid : StateBound p width cache) :
    (sub csharp p initial left right cache).cost ≤ subBudget csharp height initial.length width := by
  have negative := SchoofCanonicalNegationWork.host_bounded csharp p height width (Fact.out : Nat.Prime p).pos
    within right rightNormalized rightLength
  have negation := SchoofCanonicalNegationWork.cost_bound csharp p height width within right
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos right rightNormalized) rightLength
  have summed := add_complete_cost csharp p height width within initial left
    (SchoofCanonicalNegationWork.host csharp p right) cache valid degree positive hl negative cacheValid
  change SchoofCanonicalNegationWork.cost csharp p right+
    (add csharp p initial left (SchoofCanonicalNegationWork.host csharp p right) cache).cost+2 ≤ _
  unfold subBudget
  omega

end Cryptopals.SEAQuotientSumWork
