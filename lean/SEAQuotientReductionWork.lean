import SchoofModularProductWork

set_option autoImplicit false

/-! The actual two quotient-adapter reduction policies. Python retains
the degree-96 reciprocal cache; SeaProposal's CSharp adapter instead
calls ordinary polynomial division, even for a large modulus. No cache
growth or inverse witness is supplied as a runtime certificate. -/
namespace Cryptopals.SEAQuotientReductionWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofModularProductWork SchoofSignedProductWork

noncomputable def execute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (cache : Cache) : SchoofBinaryPowerWork.Step (List Int) Cache :=
  if csharp then
    ⟨(sourceDivisionResult p initial input 1 1 (by simp)).2,cache,
      SchoofDivisionWrapperWork.cost p initial input 1 1 (by simp)+2⟩
  else
    let reduced := SchoofReductionDispatchWork.execute false p initial input cache.values cache.positive
    ⟨reduced.values,⟨reduced.cache,SchoofReductionDispatchWork.cache_positive false p initial input cache.values cache.positive⟩,
      SchoofReductionDispatchWork.cost false p initial input cache.values cache.positive+2⟩

def budget (csharp : Bool) (height inputHeight count degree limit : Nat) : Nat :=
  (if csharp then SchoofDivisionWrapperWork.budget height inputHeight count degree
    else SchoofReductionDispatchWork.budget height inputHeight count degree limit)+2

theorem csharp_retains_cache (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (cache : Cache) :
    (execute true p initial input cache).state=cache := rfl

theorem python_dispatch (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (cache : Cache) :
    (execute false p initial input cache).value=
      (SchoofReductionDispatchWork.execute false p initial input cache.values cache.positive).values := rfl

theorem value_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (cache : Cache) :
    normalizeFieldArray p (execute csharp p initial input cache).value=
      (execute csharp p initial input cache).value := by
  cases csharp
  · exact SchoofReductionDispatchWork.result_canonical false p (Fact.out : Nat.Prime p).pos initial input cache.values cache.positive
  · exact sourceDivisionResult_remainder_canonical p initial input 1 1 (by simp)

theorem value_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (cache : Cache) :
    (execute csharp p initial input cache).value.length ≤ initial.length := by
  cases csharp
  · exact SchoofModularProductWork.reducer_length false p initial input cache.values cache.positive
  · have bound := (sourceDivisionResult_certificate p initial input 1 1 (by simp)).2
    simp only [List.length_append,List.length_singleton] at bound
    exact Nat.le_of_lt_succ bound

theorem value_bounded (csharp : Bool) (p height width : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial input : List Int) (cache : Cache)
    (degree : initial.length ≤ width) :
    Bounded height width (execute csharp p initial input cache).value :=
  canonical_bounded p height width within _
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _
      (value_normalized csharp p initial input cache))
    ((value_length csharp p initial input cache).trans degree)

theorem cache_bounded (csharp : Bool) (p limit : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (cache : Cache)
    (valid : Canonical p cache.values) (inputBound : input.length ≤ limit)
    (cacheBound : cache.values.length ≤ limit) :
    Canonical p (execute csharp p initial input cache).state.values ∧
      (execute csharp p initial input cache).state.values.length ≤ limit := by
  cases csharp
  · exact ⟨SchoofReductionDispatchWork.cache_canonical false p (Fact.out : Nat.Prime p).pos
      initial input cache.values cache.positive valid,
      reducer_cache_limit false p limit initial input cache.values cache.positive inputBound cacheBound⟩
  · exact ⟨valid,cacheBound⟩

theorem reciprocal_preserved (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (cache : Cache) (correct : Reciprocal p initial cache) :
    Reciprocal p initial (execute csharp p initial input cache).state := by
  cases csharp
  · exact SchoofReductionDispatchWork.cache_reciprocal false p initial input cache.values cache.positive correct
  · exact correct

theorem modulus_monic (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (valid : Canonical p initial) : (denote p (initial++[1])).Monic := by
  have monic := normalized_modulus_is_monic p initial 1 1 (by simp)
  have normalized := SchoofReductionDispatchWork.unit_normalization p (initial++[1])
    (SchoofFastReducerWork.modulus_canonical p (Fact.out : Nat.Prime p).one_lt initial valid)
  rw [normalized] at monic
  exact monic

theorem value_polynomial (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (cache : Cache) (valid : Canonical p initial)
    (correct : Reciprocal p initial cache) :
    denote p (execute csharp p initial input cache).value=
      denote p input % denote p (initial++[1]) := by
  cases csharp
  · have actual := SchoofReductionDispatchWork.result_correct false p initial input cache.values cache.positive valid correct
    rw [Polynomial.modByMonic_eq_mod _ (modulus_monic p initial valid)] at actual
    exact actual
  · exact sourceDivisionResult_polynomial_mod p initial input 1 1 (by simp)

theorem host_values_agree (p : Nat) [Fact (Nat.Prime p)]
    (initial input : List Int) (left right : Cache) (valid : Canonical p initial)
    (leftCorrect : Reciprocal p initial left) (rightCorrect : Reciprocal p initial right) :
    (execute false p initial input left).value=(execute true p initial input right).value := by
  have polynomial := (value_polynomial false p initial input left valid leftCorrect).trans
    (value_polynomial true p initial input right valid rightCorrect).symm
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  simpa only [value_normalized] using same

theorem budget_count_mono (csharp : Bool) (height inputHeight degree limit small large : Nat)
    (within : small ≤ large) :
    budget csharp height inputHeight small degree limit ≤
      budget csharp height inputHeight large degree limit := by
  cases csharp
  · exact Nat.add_le_add_right (dispatch_budget_count_monotone height inputHeight degree limit small large within) 2
  · unfold budget SchoofDivisionWrapperWork.budget
    simp only [ite_true]
    gcongr

theorem complete_cost (csharp : Bool) (p height inputHeight limit : Nat) [Fact (Nat.Prime p)]
    (within : p < 2^height) (initial input : List Int) (cache : Cache)
    (valid : Canonical p initial) (cacheValid : Canonical p cache.values)
    (modulusBound : initial.length+1 ≤ limit) (inputBound : input.length ≤ limit)
    (cacheBound : cache.values.length ≤ limit)
    (bounded : ∀ value ∈ input,value.natAbs.size ≤ inputHeight) :
    (execute csharp p initial input cache).cost ≤
      budget csharp height inputHeight input.length initial.length limit := by
  cases csharp
  · exact Nat.add_le_add_right (SchoofReductionDispatchWork.cost_bound false p height inputHeight limit
      (Fact.out : Nat.Prime p).one_lt within initial input cache.values cache.positive valid cacheValid
      modulusBound inputBound cacheBound bounded) 2
  · have parentValid := SchoofFastReducerWork.modulus_canonical p (Fact.out : Nat.Prime p).one_lt initial valid
    exact Nat.add_le_add_right (SchoofDivisionWrapperWork.cost_bound p height inputHeight within
      initial input 1 1 (by simp) bounded parentValid ⟨by decide,by exact_mod_cast (Fact.out : Nat.Prime p).one_lt⟩) 2

end Cryptopals.SEAQuotientReductionWork
