import SEAQuotientConstructionWork
import SEAQuotientConstantWork
import SEAQuotientSumWork
import SEAQuotientDivisionWork
import SEAQuotientPowerWork
import SEAQuotientInverseAgreement

set_option autoImplicit false

/-! One closed mathematical contract for every actual generic quotient
operation. Output bounds, retained state and complete attempted costs are
derived from the original monic input and its freshly initialized cache.
The whole sparse partial and target programs remain separate consumers. -/
namespace Cryptopals.SEAQuotientArithmeticWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofModularProductWork

inductive Operation where
  | constant (value : Int)
  | add | sub | mul | div | neg
  | power (exponent : Nat)

def ValueSafe (p degree : Nat) (value : List Int) : Prop :=
  normalizeFieldArray p value=value ∧ value.length ≤ degree

def CacheSafe (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (cache : Cache) : Prop :=
  StateBound p initial.length cache ∧ Reciprocal p initial cache

def promote (step : SchoofBinaryPowerWork.Step (List Int) Cache) :
    SchoofBinaryPowerWork.Step (Option (List Int)) Cache := ⟨some step.value,step.state,step.cost⟩

noncomputable def execute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (valid : Canonical p initial) (positive : 0 < initial.length)
    (op : Operation) (left right : List Int) (rightNormalized : normalizeFieldArray p right=right)
    (cache : Cache) : SchoofBinaryPowerWork.Step (Option (List Int)) Cache :=
  match op with
  | .constant value => promote (SEAQuotientConstantWork.step csharp p initial value cache)
  | .add => promote (SEAQuotientSumWork.add csharp p initial left right cache)
  | .sub => promote (SEAQuotientSumWork.sub csharp p initial left right cache)
  | .mul => promote (SEAQuotientProductWork.step csharp p initial left right cache)
  | .div => SEAQuotientDivisionWork.step csharp p initial left right valid positive rightNormalized cache
  | .neg => ⟨some (SchoofCanonicalNegationWork.host csharp p left),cache,
      SchoofCanonicalNegationWork.cost csharp p left⟩
  | .power exponent =>
      let result := SEAQuotientPowerWork.power csharp p initial exponent left cache
      ⟨some result.value,result.state,SEAQuotientPowerWork.cost csharp p initial exponent left cache⟩

def budget (csharp : Bool) (height degree : Nat) : Operation → Nat
  | .constant value => SEAQuotientConstantWork.budget csharp height value.natAbs.size degree degree
  | .add => SEAQuotientSumWork.addBudget csharp height degree degree
  | .sub => SEAQuotientSumWork.subBudget csharp height degree degree
  | .mul => SEAQuotientProductWork.budget csharp height degree degree
  | .div => SEAQuotientDivisionWork.budget csharp height degree degree
  | .neg => SchoofCanonicalNegationWork.budget height degree
  | .power exponent => SEAQuotientPowerWork.budget csharp height degree degree exponent.size

theorem original_bounds (p height degree : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (value : List Int) (good : ValueSafe p degree value) : Bounded height degree value :=
  canonical_bounded p height degree within value
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos value good.1) good.2

theorem initialized_cache (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (positive : 0 < initial.length) :
    CacheSafe p initial (SEAQuotientConstructionWork.execute csharp p initial).cache :=
  SEAQuotientConstructionWork.cache_from_input csharp p initial.length initial positive

theorem returned_value_safe (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (valid : Canonical p initial) (positive : 0 < initial.length)
    (op : Operation) (left right : List Int) (rightNormalized : normalizeFieldArray p right=right)
    (leftGood : ValueSafe p initial.length left) (cache : Cache) (answer : List Int)
    (returned : (execute csharp p initial valid positive op left right rightNormalized cache).value=some answer) :
    ValueSafe p initial.length answer := by
  cases op with
  | constant value =>
      have equal : (SEAQuotientConstantWork.step csharp p initial value cache).value=answer := Option.some.inj returned
      rw [← equal]
      exact ⟨SEAQuotientConstantWork.value_normalized csharp p initial value cache,
        SEAQuotientReductionWork.value_length csharp p initial [value] cache⟩
  | add =>
      have equal : (SEAQuotientSumWork.add csharp p initial left right cache).value=answer := Option.some.inj returned
      rw [← equal]
      exact ⟨SEAQuotientSumWork.add_normalized csharp p initial left right cache,
        SEAQuotientSumWork.add_length csharp p initial left right cache⟩
  | sub =>
      have equal : (SEAQuotientSumWork.sub csharp p initial left right cache).value=answer := Option.some.inj returned
      rw [← equal]
      exact ⟨SEAQuotientSumWork.sub_normalized csharp p initial left right cache,
        SEAQuotientSumWork.add_length csharp p initial left (SchoofCanonicalNegationWork.host csharp p right) cache⟩
  | mul =>
      have equal : (SEAQuotientProductWork.step csharp p initial left right cache).value=answer := Option.some.inj returned
      rw [← equal]
      exact ⟨SEAQuotientProductWork.value_normalized csharp p initial left right cache,
        SEAQuotientProductWork.value_length csharp p initial left right cache⟩
  | div => exact SEAQuotientDivisionWork.returned_shape csharp p initial left right valid positive rightNormalized cache answer returned
  | neg =>
      have equal : SchoofCanonicalNegationWork.host csharp p left=answer := Option.some.inj returned
      rw [← equal]
      exact ⟨SchoofCanonicalNegationWork.host_normalized csharp p (Fact.out : Nat.Prime p).pos left leftGood.1,
        (SchoofCanonicalNegationWork.host_length csharp p (Fact.out : Nat.Prime p).pos left leftGood.1).le.trans leftGood.2⟩
  | power exponent =>
      have equal : (SEAQuotientPowerWork.power csharp p initial exponent left cache).value=answer := Option.some.inj returned
      rw [← equal]
      exact ⟨SEAQuotientPowerWork.value_normalized csharp p initial exponent left cache,
        SEAQuotientPowerWork.value_length csharp p initial positive exponent left cache⟩

theorem cache_preserved (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial : List Int) (valid : Canonical p initial) (positive : 0 < initial.length)
    (op : Operation) (left right : List Int) (leftGood : ValueSafe p initial.length left)
    (rightGood : ValueSafe p initial.length right) (cache : Cache) (cacheGood : CacheSafe p initial cache) :
    CacheSafe p initial (execute csharp p initial valid positive op left right rightGood.1 cache).state := by
  have leftBound := original_bounds p height initial.length within left leftGood
  have rightBound := original_bounds p height initial.length within right rightGood
  cases op with
  | constant value => exact ⟨SEAQuotientConstantWork.cache_bounded csharp p initial.length initial value cache positive cacheGood.1,
      SEAQuotientConstantWork.reciprocal_preserved csharp p initial value cache cacheGood.2⟩
  | add => exact ⟨SEAQuotientSumWork.add_cache_bounded csharp p height initial.length initial left right cache leftBound rightBound cacheGood.1,
      SEAQuotientSumWork.add_reciprocal csharp p initial left right cache cacheGood.2⟩
  | sub =>
      have negative := SchoofCanonicalNegationWork.host_bounded csharp p height initial.length
        (Fact.out : Nat.Prime p).pos within right rightGood.1 rightGood.2
      exact ⟨SEAQuotientSumWork.add_cache_bounded csharp p height initial.length initial left
          (SchoofCanonicalNegationWork.host csharp p right) cache leftBound negative cacheGood.1,
        SEAQuotientSumWork.add_reciprocal csharp p initial left (SchoofCanonicalNegationWork.host csharp p right) cache cacheGood.2⟩
  | mul => exact ⟨SEAQuotientProductWork.cache_bounded csharp p height initial.length initial left right cache leftBound rightBound cacheGood.1,
      SEAQuotientProductWork.reciprocal_preserved csharp p initial left right cache cacheGood.2⟩
  | div => exact ⟨SEAQuotientDivisionWork.cache_bounded csharp p initial left right valid positive rightGood.1
      height initial.length within (Nat.le_refl _) leftBound cache cacheGood.1,
      SEAQuotientDivisionWork.reciprocal_preserved csharp p initial left right valid positive rightGood.1 cache cacheGood.2⟩
  | neg => exact cacheGood
  | power exponent =>
      have loop := SEAQuotientPowerWork.loop_closed csharp p height initial.length exponent.size within initial valid
        (Nat.le_refl _) positive exponent (Nat.le_refl _) left cache leftBound cacheGood.1
      exact ⟨loop.2.2.1,SEAQuotientPowerWork.reciprocal_preserved csharp p initial exponent left cache cacheGood.2⟩

theorem complete_cost (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial : List Int) (valid : Canonical p initial) (positive : 0 < initial.length)
    (op : Operation) (left right : List Int) (leftGood : ValueSafe p initial.length left)
    (rightGood : ValueSafe p initial.length right) (cache : Cache) (cacheGood : CacheSafe p initial cache) :
    (execute csharp p initial valid positive op left right rightGood.1 cache).cost ≤
      budget csharp height initial.length op := by
  have leftBound := original_bounds p height initial.length within left leftGood
  have rightBound := original_bounds p height initial.length within right rightGood
  cases op with
  | constant value =>
      exact SEAQuotientConstantWork.complete_cost csharp p height value.natAbs.size initial.length within
        initial value cache valid (Nat.le_refl _) positive (Nat.le_refl _) cacheGood.1
  | add =>
      exact SEAQuotientSumWork.add_complete_cost csharp p height initial.length within initial left right cache valid
        (Nat.le_refl _) positive leftBound rightBound cacheGood.1
  | sub =>
      exact SEAQuotientSumWork.sub_complete_cost csharp p height initial.length within initial left right cache valid
        (Nat.le_refl _) positive leftBound rightGood.1 rightGood.2 cacheGood.1
  | mul =>
      exact SEAQuotientProductWork.complete_cost csharp p height initial.length within initial left right cache valid
        (Nat.le_refl _) positive leftBound rightBound cacheGood.1
  | div =>
      exact SEAQuotientDivisionWork.complete_cost csharp p initial left right valid positive rightGood.1
        height initial.length within (Nat.le_refl _) positive leftBound rightGood.2 cache cacheGood.1
  | neg =>
      exact SchoofCanonicalNegationWork.cost_bound csharp p height initial.length within left
        (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos left leftGood.1) leftGood.2
  | power exponent =>
      exact SEAQuotientPowerWork.complete_cost csharp p height initial.length exponent.size within initial valid
        (Nat.le_refl _) positive exponent (Nat.le_refl _) left cache leftBound cacheGood.1

theorem whole_operation_closed (csharp : Bool) (p height : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial : List Int) (valid : Canonical p initial) (positive : 0 < initial.length)
    (op : Operation) (left right : List Int) (leftGood : ValueSafe p initial.length left)
    (rightGood : ValueSafe p initial.length right) (cache : Cache) (cacheGood : CacheSafe p initial cache) :
    let result := execute csharp p initial valid positive op left right rightGood.1 cache
    (∀ answer,result.value=some answer → ValueSafe p initial.length answer) ∧
      CacheSafe p initial result.state ∧ result.cost ≤ budget csharp height initial.length op :=
  ⟨fun answer returned => returned_value_safe csharp p initial valid positive op left right rightGood.1 leftGood cache answer returned,
    cache_preserved csharp p height within initial valid positive op left right leftGood rightGood cache cacheGood,
    complete_cost csharp p height within initial valid positive op left right leftGood rightGood cache cacheGood⟩

def formula {K : Type*} [Field K] (op : Operation) (left right : K) : K :=
  match op with
  | .constant value => value
  | .add => left+right
  | .sub => left-right
  | .mul => left*right
  | .div => left/right
  | .neg => -left
  | .power exponent => left^exponent

theorem remainder_at_root (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    {K : Type*} [CommRing K] (hom : ZMod p →+* K) (root : K)
    (rootLaw : (denote p (initial++[1])).eval₂ hom root=0) (input : Polynomial (ZMod p)) :
    (input % denote p (initial++[1])).eval₂ hom root=input.eval₂ hom root := by
  have evaluated := congrArg (Polynomial.eval₂ hom root)
    (EuclideanDomain.mod_add_div input (denote p (initial++[1])))
  simpa only [Polynomial.eval₂_add,Polynomial.eval₂_mul,rootLaw,zero_mul,add_zero] using evaluated

theorem returned_at_root (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (valid : Canonical p initial) (positive : 0 < initial.length)
    (op : Operation) (left right : List Int) (rightNormalized : normalizeFieldArray p right=right)
    (leftGood : ValueSafe p initial.length left) (cache : Cache) (correct : Reciprocal p initial cache)
    {K : Type*} [Field K] (hom : ZMod p →+* K) (root : K)
    (rootLaw : (denote p (initial++[1])).eval₂ hom root=0) (answer : List Int)
    (returned : (execute csharp p initial valid positive op left right rightNormalized cache).value=some answer) :
    (denote p answer).eval₂ hom root=formula op ((denote p left).eval₂ hom root) ((denote p right).eval₂ hom root) := by
  cases op with
  | constant value =>
      have equal : (SEAQuotientConstantWork.step csharp p initial value cache).value=answer := Option.some.inj returned
      rw [← equal]
      change (denote p (SEAQuotientConstantWork.step csharp p initial value cache).value).eval₂ hom root=(value : K)
      rw [SEAQuotientConstantWork.value_constant csharp p initial value cache positive valid correct,Polynomial.eval₂_C]
      exact map_intCast hom value
  | add =>
      have equal : (SEAQuotientSumWork.add csharp p initial left right cache).value=answer := Option.some.inj returned
      rw [← equal]
      change (denote p (SEAQuotientSumWork.add csharp p initial left right cache).value).eval₂ hom root=_+_
      rw [SEAQuotientSumWork.add_polynomial csharp p initial left right cache valid correct,
        remainder_at_root p initial hom root rootLaw,Polynomial.eval₂_add]
  | sub =>
      have equal : (SEAQuotientSumWork.sub csharp p initial left right cache).value=answer := Option.some.inj returned
      rw [← equal]
      change (denote p (SEAQuotientSumWork.sub csharp p initial left right cache).value).eval₂ hom root=_-_
      rw [SEAQuotientSumWork.sub_polynomial csharp p initial left right cache rightNormalized valid correct,
        remainder_at_root p initial hom root rootLaw,Polynomial.eval₂_sub]
  | mul =>
      have equal : (SEAQuotientProductWork.step csharp p initial left right cache).value=answer := Option.some.inj returned
      rw [← equal]
      change (denote p (SEAQuotientProductWork.step csharp p initial left right cache).value).eval₂ hom root=_*_
      rw [SEAQuotientProductWork.value_polynomial csharp p initial left right cache valid correct,
        remainder_at_root p initial hom root rootLaw,Polynomial.eval₂_mul]
  | div =>
      exact SEAQuotientDivisionWork.returned_at_root csharp p initial left right valid positive rightNormalized
        hom root rootLaw cache correct answer returned
  | neg =>
      have equal : SchoofCanonicalNegationWork.host csharp p left=answer := Option.some.inj returned
      rw [← equal]
      change (denote p (SchoofCanonicalNegationWork.host csharp p left)).eval₂ hom root= -_
      have negative : denote p (SchoofCanonicalNegationWork.host csharp p left)= -denote p left := by
        rw [SchoofCanonicalNegationWork.host_eq_source csharp p (Fact.out : Nat.Prime p).pos left leftGood.1]
        exact sourceIntegerNeg_correct p left
      rw [negative,Polynomial.eval₂_neg]
  | power exponent =>
      have equal : (SEAQuotientPowerWork.power csharp p initial exponent left cache).value=answer := Option.some.inj returned
      rw [← equal]
      change (denote p (SEAQuotientPowerWork.power csharp p initial exponent left cache).value).eval₂ hom root=_^exponent
      rw [SEAQuotientPowerWork.value_polynomial csharp p initial positive exponent left cache valid correct,
        remainder_at_root p initial hom root rootLaw,Polynomial.eval₂_pow]

end Cryptopals.SEAQuotientArithmeticWork
