import SchoofReverseInverseVerification

set_option autoImplicit false

/-! Actual degree-96 dispatch with the newly generated native cache,
literal canonical results, retained reciprocal state and full per-call
arithmetic budgets for both host policies. -/
namespace Cryptopals.SchoofReductionDispatchWork

open Polynomial SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofFastReducerWork

def execute (csharp : Bool) (p : Nat) (initial input cache : List Int) (positive : 0<cache.length) :
    SchoofNewtonFastExecution.Report :=
  if 96 ≤ initial.length then SchoofNewtonFastExecution.execute csharp p initial input cache positive
  else ⟨SchoofReductionWrapperWork.result p csharp initial input,cache,[]⟩

theorem fast_selected (csharp : Bool) (p : Nat) (initial input cache : List Int) (positive : 0<cache.length)
    (large : 96 ≤ initial.length) :
    execute csharp p initial input cache positive=SchoofNewtonFastExecution.execute csharp p initial input cache positive := by
  simp only [execute,large,↓reduceIte]

theorem small_retains_cache (csharp : Bool) (p : Nat) (initial input cache : List Int) (positive : 0<cache.length)
    (small : initial.length<96) : (execute csharp p initial input cache positive).cache=cache := by
  simp only [execute,show ¬96 ≤ initial.length by omega,↓reduceIte]

theorem unit_normalization (p : Nat) (values : List Int) (valid : Canonical p values) :
    normalizeIntegerCoefficients p values 1=values := by
  induction values with
  | nil => rfl
  | cons value rest ih =>
      change (value*1%(p:Int))::normalizeIntegerCoefficients p rest 1=value::rest
      rw [Int.mul_one,cell_reduced p value (valid value List.mem_cons_self),
        ih (fun next member => valid next (List.mem_cons_of_mem value member))]

theorem schoolbook_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int)
    (valid : Canonical p initial) :
    denote p (SchoofReductionWrapperWork.result p csharp initial input)=denote p input %ₘ denote p (initial++[1]) := by
  have normalized := unit_normalization p (initial++[1]) (modulus_canonical p (Fact.out : Nat.Prime p).one_lt initial valid)
  have actual := SchoofReductionWrapperWork.result_correct p csharp initial input 1 1 (by simp)
  dsimp only at actual
  rw [normalized,List.take_left] at actual
  exact actual

theorem result_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial input cache : List Int)
    (positive : 0<cache.length) (initialValid : Canonical p initial)
    (correct : (X : Polynomial (ZMod p))^cache.length ∣ 1-denote p ((initial++[1]).reverse)*denote p cache) :
    denote p (execute csharp p initial input cache positive).values=denote p input %ₘ denote p (initial++[1]) := by
  unfold execute
  split
  · exact SchoofNewtonFastExecution.execute_correct csharp p initial input cache positive correct
  · exact schoolbook_correct csharp p initial input initialValid

theorem result_canonical (csharp : Bool) (p : Nat) (fieldPositive : 0<p) (initial input cache : List Int)
    (positive : 0<cache.length) :
    normalizeFieldArray p (execute csharp p initial input cache positive).values=(execute csharp p initial input cache positive).values := by
  unfold execute
  split
  · exact SchoofNewtonFastExecution.execute_canonical csharp p initial input cache positive
  · exact SchoofReductionWrapperWork.result_canonical p fieldPositive csharp initial input

theorem cache_reciprocal (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial input cache : List Int)
    (positive : 0<cache.length)
    (correct : (X : Polynomial (ZMod p))^cache.length ∣ 1-denote p ((initial++[1]).reverse)*denote p cache) :
    let final := (execute csharp p initial input cache positive).cache
    (X : Polynomial (ZMod p))^final.length ∣ 1-denote p ((initial++[1]).reverse)*denote p final := by
  unfold execute
  split
  · exact SchoofNewtonFastExecution.execute_reciprocal csharp p initial input cache positive correct
  · exact correct

def requested (csharp : Bool) (p : Nat) (initial input : List Int) : Nat :=
  if 96 ≤ initial.length then (SchoofReductionWrapperWork.prepare p csharp input).length-initial.length else 0

theorem cache_length (csharp : Bool) (p : Nat) (initial input cache : List Int) (positive : 0<cache.length) :
    (execute csharp p initial input cache positive).cache.length=max cache.length (requested csharp p initial input) := by
  unfold execute requested
  split
  · unfold SchoofNewtonFastExecution.execute
    dsimp only
    split
    · rename_i short
      simp only [show (SchoofReductionWrapperWork.prepare p csharp input).length-initial.length=0 by omega,Nat.max_zero]
    · exact SchoofNewtonCacheExecution.length_exact csharp p ((initial++[1]).reverse) _ cache positive
  · exact (Nat.max_zero _).symm

theorem cache_positive (csharp : Bool) (p : Nat) (initial input cache : List Int) (positive : 0<cache.length) :
    0<(execute csharp p initial input cache positive).cache.length := by
  rw [cache_length]
  omega

theorem cache_canonical (csharp : Bool) (p : Nat) (fieldPositive : 0<p) (initial input cache : List Int)
    (positive : 0<cache.length) (valid : Canonical p cache) :
    Canonical p (execute csharp p initial input cache positive).cache := by
  unfold execute
  split
  · unfold SchoofNewtonFastExecution.execute
    dsimp only
    split
    · exact valid
    · exact SchoofNewtonCacheExecution.cache_canonical csharp p fieldPositive _ _ cache positive valid
  · exact valid

theorem policies_agree (p : Nat) [Fact (Nat.Prime p)] (initial input left right : List Int)
    (leftPositive : 0<left.length) (rightPositive : 0<right.length) (valid : Canonical p initial)
    (leftCorrect : (X : Polynomial (ZMod p))^left.length ∣ 1-denote p ((initial++[1]).reverse)*denote p left)
    (rightCorrect : (X : Polynomial (ZMod p))^right.length ∣ 1-denote p ((initial++[1]).reverse)*denote p right) :
    (execute false p initial input left leftPositive).values=(execute true p initial input right rightPositive).values := by
  have equal := normalizeFieldArray_eq_of_polynomial_eq p _ _
    ((result_correct false p initial input left leftPositive valid leftCorrect).trans
      (result_correct true p initial input right rightPositive valid rightCorrect).symm)
  simpa only [result_canonical _ p (Fact.out : Nat.Prime p).pos] using equal

def cost (csharp : Bool) (p : Nat) (initial input cache : List Int) (positive : 0<cache.length) : Nat :=
  if 96 ≤ initial.length then SchoofFastReducerWork.cost csharp p initial input cache positive+1
  else SchoofReductionWrapperWork.cost p csharp initial input+input.length+initial.length+4

def budget (bits inputBits count degree limit : Nat) : Nat :=
  if 96 ≤ degree then SchoofFastReducerWork.budget bits inputBits count limit+1
  else SchoofReductionWrapperWork.budget bits inputBits count degree+count+degree+4

theorem cost_bound (csharp : Bool) (p bits inputBits limit : Nat) (oneLt : 1<p) (within : p<2^bits)
    (initial input cache : List Int) (positive : 0<cache.length)
    (initialValid : Canonical p initial) (cacheValid : Canonical p cache)
    (modulusBound : initial.length+1 ≤ limit) (inputBound : input.length ≤ limit) (cacheBound : cache.length ≤ limit)
    (bounded : ∀ value ∈ input, value.natAbs.size ≤ inputBits) :
    cost csharp p initial input cache positive ≤ budget bits inputBits input.length initial.length limit := by
  unfold cost budget
  split
  · exact Nat.add_le_add_right (SchoofFastReducerWork.cost_bound csharp p bits inputBits limit oneLt within
      initial input cache positive initialValid cacheValid modulusBound inputBound cacheBound bounded) 1
  · have actual := SchoofReductionWrapperWork.cost_bound p bits inputBits (by omega) within csharp initial input initialValid bounded
    omega

end Cryptopals.SchoofReductionDispatchWork
