import SEAQuotientProductWork
import SEAQuotientInverseWork

set_option autoImplicit false

/-! The actual inverse-then-product quotient division. A failed ordinary
Euclid run leaves the reciprocal cache untouched and skips the product.
All successful value, cache and field-evaluation properties are derived. -/
namespace Cryptopals.SEAQuotientDivisionWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofSignedProductWork SchoofModularProductWork

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial left right : List Int)
  (valid : Canonical p initial) (positive : 0 < initial.length)
  (normalized : normalizeFieldArray p right=right)

noncomputable def step (cache : Cache) : SchoofBinaryPowerWork.Step (Option (List Int)) Cache :=
  let inverse := SEAQuotientInverseWork.step csharp p initial right valid positive normalized cache
  match inverse.value with
  | none => ⟨none,cache,inverse.cost+1⟩
  | some value =>
      let product := SEAQuotientProductWork.step csharp p initial left value cache
      ⟨some product.value,product.state,inverse.cost+product.cost+2⟩

def budget (csharp : Bool) (height degree width : Nat) : Nat :=
  SchoofNormInverseWork.budget height degree+SEAQuotientProductWork.budget csharp height degree width+2

theorem success_iff_gcd_one (cache : Cache) :
    (step csharp p initial left right valid positive normalized cache).value.isSome=true ↔
      sourceMonicGcd p right (initial++[1])=[1] := by
  have inverse := SEAQuotientInverseWork.success_iff_gcd_one csharp p initial right valid positive normalized cache
  unfold step
  dsimp only
  split <;> simp_all only [Option.isSome_none,Option.isSome_some,Bool.false_eq_true,true_iff]

theorem rejection_exact (cache : Cache)
    (failed : (SEAQuotientInverseWork.step csharp p initial right valid positive normalized cache).value=none) :
    step csharp p initial left right valid positive normalized cache=
      ⟨none,cache,(SEAQuotientInverseWork.step csharp p initial right valid positive normalized cache).cost+1⟩ := by
  simp only [step,failed]

theorem returned_product (cache : Cache) (answer : List Int)
    (returned : (step csharp p initial left right valid positive normalized cache).value=some answer) :
    ∃ inverse, (SEAQuotientInverseWork.step csharp p initial right valid positive normalized cache).value=some inverse ∧
      (SEAQuotientProductWork.step csharp p initial left inverse cache).value=answer ∧
      (step csharp p initial left right valid positive normalized cache).state=
        (SEAQuotientProductWork.step csharp p initial left inverse cache).state := by
  unfold step at returned ⊢
  dsimp only at returned ⊢
  split at returned
  · contradiction
  next inverse found =>
    refine ⟨inverse,found,Option.some.inj returned,?_⟩
    rfl

theorem returned_shape (cache : Cache) (answer : List Int)
    (returned : (step csharp p initial left right valid positive normalized cache).value=some answer) :
    normalizeFieldArray p answer=answer ∧ answer.length ≤ initial.length := by
  obtain ⟨inverse,_,equal,_⟩ := returned_product csharp p initial left right valid positive normalized cache answer returned
  rw [← equal]
  exact ⟨SEAQuotientProductWork.value_normalized csharp p initial left inverse cache,
    SEAQuotientProductWork.value_length csharp p initial left inverse cache⟩

theorem returned_bounded (height width : Nat) (within : p < 2^height)
    (degree : initial.length ≤ width) (cache : Cache) (answer : List Int)
    (returned : (step csharp p initial left right valid positive normalized cache).value=some answer) :
    Bounded height width answer := by
  have shape := returned_shape csharp p initial left right valid positive normalized cache answer returned
  exact canonical_bounded p height width within answer
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos answer shape.1)
    (shape.2.trans degree)

theorem reciprocal_preserved (cache : Cache) (correct : Reciprocal p initial cache) :
    Reciprocal p initial (step csharp p initial left right valid positive normalized cache).state := by
  unfold step
  dsimp only
  split
  · exact correct
  next inverse _ => exact SEAQuotientProductWork.reciprocal_preserved csharp p initial left inverse cache correct

theorem cache_bounded (height width : Nat) (within : p < 2^height)
    (degree : initial.length ≤ width) (bounded : Bounded height width left)
    (cache : Cache) (cacheValid : StateBound p width cache) :
    StateBound p width (step csharp p initial left right valid positive normalized cache).state := by
  unfold step
  dsimp only
  split
  · exact cacheValid
  next inverse found =>
    have inverseBound := SEAQuotientInverseWork.returned_bounded csharp p initial right valid positive normalized
      height width within degree cache inverse found
    exact SEAQuotientProductWork.cache_bounded csharp p height width initial left inverse cache bounded inverseBound cacheValid

theorem complete_cost (height width : Nat) (within : p < 2^height)
    (degree : initial.length ≤ width) (widthPositive : 0 < width)
    (bounded : Bounded height width left) (rightLength : right.length ≤ initial.length)
    (cache : Cache) (cacheValid : StateBound p width cache) :
    (step csharp p initial left right valid positive normalized cache).cost ≤
      budget csharp height initial.length width := by
  have inverseWork := SEAQuotientInverseWork.complete_cost csharp p initial right valid positive normalized
    height within rightLength cache
  unfold step
  dsimp only
  split
  · dsimp only
    unfold budget
    omega
  next inverse found =>
    have inverseBound := SEAQuotientInverseWork.returned_bounded csharp p initial right valid positive normalized
      height width within degree cache inverse found
    have productWork := SEAQuotientProductWork.complete_cost csharp p height width within initial left inverse cache
      valid degree widthPositive bounded inverseBound cacheValid
    dsimp only
    unfold budget
    omega

theorem returned_at_root {K : Type*} [Field K] (hom : ZMod p →+* K) (root : K)
    (rootLaw : (denote p (initial++[1])).eval₂ hom root=0) (cache : Cache)
    (correct : Reciprocal p initial cache) (answer : List Int)
    (returned : (step csharp p initial left right valid positive normalized cache).value=some answer) :
    (denote p answer).eval₂ hom root=(denote p left).eval₂ hom root/(denote p right).eval₂ hom root := by
  obtain ⟨inverse,found,equal,_⟩ := returned_product csharp p initial left right valid positive normalized cache answer returned
  have inverseLaw := SEAQuotientInverseWork.returned_at_root csharp p initial right valid positive normalized
    hom root rootLaw cache inverse found
  have nonzero := SEAQuotientInverseWork.returned_nonzero_at_root csharp p initial right valid positive normalized
    hom root rootLaw cache inverse found
  have inverseValue : (denote p inverse).eval₂ hom root=((denote p right).eval₂ hom root)⁻¹ := by
    apply mul_left_cancel₀ nonzero
    rw [inverseLaw,mul_inv_cancel₀ nonzero]
  have product := SEAQuotientProductWork.value_polynomial csharp p initial left inverse cache valid correct
  rw [equal] at product
  have equation := EuclideanDomain.mod_add_div (denote p left*denote p inverse) (denote p (initial++[1]))
  have evaluated := congrArg (Polynomial.eval₂ hom root) equation
  simp only [Polynomial.eval₂_add,Polynomial.eval₂_mul,rootLaw,zero_mul,add_zero] at evaluated
  rw [product,evaluated,inverseValue,div_eq_mul_inv]

end Cryptopals.SEAQuotientDivisionWork
