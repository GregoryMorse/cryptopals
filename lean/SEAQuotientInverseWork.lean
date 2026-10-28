import SEAQuotientReductionWork
import SchoofNormInverseWork

set_option autoImplicit false

/-! Attempted ordinary polynomial inverse inside the generic quotient
adapter. Its Euclidean run does not touch the retained reciprocal cache.
Every rejection prefix is priced; successful outputs have derived shape
and a polynomial identity, rather than a supplied inverse certificate. -/
namespace Cryptopals.SEAQuotientInverseWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofSignedProductWork SchoofModularProductWork

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value : List Int)
  (valid : Canonical p initial) (positive : 0 < initial.length)
  (normalized : normalizeFieldArray p value=value)

noncomputable def step (cache : Cache) : SchoofBinaryPowerWork.Step (Option (List Int)) Cache :=
  ⟨SchoofNormInverseWork.result csharp p initial value valid positive normalized,cache,
    SchoofNormInverseWork.cost csharp p initial value valid positive normalized⟩

theorem cache_fixed (cache : Cache) :
    (step csharp p initial value valid positive normalized cache).state=cache := rfl

theorem success_iff_gcd_one (cache : Cache) :
    (step csharp p initial value valid positive normalized cache).value.isSome=true ↔
      sourceMonicGcd p value (initial++[1])=[1] :=
  SchoofNormInverseWork.result_isSome_iff_unit csharp p initial value valid positive normalized

theorem rejection_iff (cache : Cache) :
    (step csharp p initial value valid positive normalized cache).value=none ↔
      sourceMonicGcd p value (initial++[1])≠[1] :=
  SchoofNormInverseWork.result_none_iff csharp p initial value valid positive normalized

theorem returned_shape (cache : Cache) (answer : List Int)
    (returned : (step csharp p initial value valid positive normalized cache).value=some answer) :
    normalizeFieldArray p answer=answer ∧ answer.length ≤ initial.length :=
  SchoofNormInverseWork.returned_shape csharp p initial value valid positive normalized answer returned

theorem returned_bounded (height width : Nat) (within : p < 2^height)
    (degree : initial.length ≤ width) (cache : Cache) (answer : List Int)
    (returned : (step csharp p initial value valid positive normalized cache).value=some answer) :
    Bounded height width answer := by
  have original := SchoofNormInverseWork.returned_bounded csharp p initial value valid positive normalized
    height within answer returned
  exact ⟨original.1.trans degree,original.2⟩

theorem returned_certificate (cache : Cache) (answer : List Int)
    (returned : (step csharp p initial value valid positive normalized cache).value=some answer) :
    ∃ quotient : Polynomial (ZMod p),
      denote p value*denote p answer=denote p (initial++[1])*quotient+1 :=
  SchoofNormInverseWork.returned_certificate csharp p initial value valid positive normalized answer returned

theorem complete_cost (height : Nat) (within : p < 2^height)
    (length : value.length ≤ initial.length) (cache : Cache) :
    (step csharp p initial value valid positive normalized cache).cost ≤
      SchoofNormInverseWork.budget height initial.length :=
  SchoofNormInverseWork.cost_bound csharp p initial value valid positive normalized height within length

theorem all_prefix_sizes (length : value.length ≤ initial.length) :
    ∀ state ∈ (SchoofPolynomialEuclidExecution.run (!csharp) p (initial++[1]) value [] [1] normalized).states,
      state.oldR.length ≤ initial.length+2 ∧ state.right.length ≤ initial.length+2 ∧
        state.oldC.length ≤ initial.length+2 ∧ state.coefficient.length ≤ initial.length+2 := by
  have original := SchoofPolynomialEuclidWork.all_initial_sizes (!csharp) p (initial++[1]) value normalized
  have limit : SchoofPolynomialEuclidWork.initialLimit (initial++[1]) value=initial.length+2 := by
    unfold SchoofPolynomialEuclidWork.initialLimit
    simp only [List.length_append,List.length_singleton]
    omega
  simpa only [limit] using original

include valid in
theorem all_prefix_canonical :
    ∀ state ∈ (SchoofPolynomialEuclidExecution.run (!csharp) p (initial++[1]) value [] [1] normalized).states,
      normalizeFieldArray p state.oldR=state.oldR ∧ normalizeFieldArray p state.right=state.right ∧
        normalizeFieldArray p state.oldC=state.oldC ∧ normalizeFieldArray p state.coefficient=state.coefficient :=
  SchoofPolynomialEuclidWork.all_initial_canonical (!csharp) p (initial++[1]) value
    (SchoofModulusConstructionWork.monic_array_normalized p (Fact.out : Nat.Prime p).one_lt initial valid) normalized

theorem returned_at_root {K : Type*} [Field K] (hom : ZMod p →+* K) (root : K)
    (rootLaw : (denote p (initial++[1])).eval₂ hom root=0) (cache : Cache) (answer : List Int)
    (returned : (step csharp p initial value valid positive normalized cache).value=some answer) :
    (denote p value).eval₂ hom root*(denote p answer).eval₂ hom root=1 := by
  obtain ⟨quotient,identity⟩ := returned_certificate csharp p initial value valid positive normalized cache answer returned
  have evaluated := congrArg (Polynomial.eval₂ hom root) identity
  simpa only [Polynomial.eval₂_mul,Polynomial.eval₂_add,Polynomial.eval₂_one,rootLaw,zero_mul,zero_add] using evaluated

theorem returned_nonzero_at_root {K : Type*} [Field K] (hom : ZMod p →+* K) (root : K)
    (rootLaw : (denote p (initial++[1])).eval₂ hom root=0) (cache : Cache) (answer : List Int)
    (returned : (step csharp p initial value valid positive normalized cache).value=some answer) :
    (denote p value).eval₂ hom root≠0 := by
  have law := returned_at_root csharp p initial value valid positive normalized hom root rootLaw cache answer returned
  intro zero
  rw [zero,zero_mul] at law
  exact zero_ne_one law

end Cryptopals.SEAQuotientInverseWork
