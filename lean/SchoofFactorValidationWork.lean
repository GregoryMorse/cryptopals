import SchoofComputedFactor

set_option autoImplicit false

/-! Complete accepted proper-factor validation: both ordinary divisions
compute their own scalar inverse; normalized native multiplication, the
literal reconstruction comparison, both leading-modulo guards and the
length/remainder checks are charged. Child constructors are separate. -/
namespace Cryptopals.SchoofFactorValidationWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofSignedProductWork SchoofPointRuntime
open SchoofPolynomialArrayBounds SchoofPolynomialArithmeticWork SchoofComputedFactor

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem divisor_cells (ctx : Context p height width) (input : List Int) :
    Canonical p (lower ctx input++[lead ctx input]) := by
  rw [encoding]
  exact canonical_cells p (Fact.out : Nat.Prime p).pos _ (canonical ctx input)

theorem factor_bounded (ctx : Context p height width) (input : List Int)
    (proper : factor ctx input≠ctx.initial++[1]) : Bounded height (ctx.initial.length+1) (factor ctx input) :=
  canonical_bounded p height (ctx.initial.length+1) ctx.within _
    (canonical_cells p (Fact.out : Nat.Prime p).pos _ (canonical ctx input)) (factor_short ctx input proper).le

theorem quotient_bounded (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) :
    Bounded height (ctx.initial.length+1) (quotient ctx input) :=
  canonical_bounded p height (ctx.initial.length+1) ctx.within _
    (canonical_cells p (Fact.out : Nat.Prime p).pos _ (quotient_canonical ctx input))
    ((quotient_short ctx input nonunit proper).trans (Nat.le_succ _))

theorem native_reconstruction (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) :
    SchoofNewtonCanonicalStep.product true p (factor ctx input) (quotient ctx input)=ctx.initial++[1] := by
  have meaning := SchoofNewtonCanonicalStep.product_denotation true p (factor ctx input) (quotient ctx input)
  have old := multiplyIntegerLoops_correct p (factor ctx input) (quotient ctx input)
  have same := normalizeFieldArray_eq_of_polynomial_eq p _ _ (meaning.trans old.symm)
  have canonical := normalizeFieldArray_multiplyIntegerLoops p (factor ctx input) (quotient ctx input)
  simpa only [SchoofNewtonCanonicalStep.product,↓reduceIte,normalizeFieldArray_idempotent,canonical,
    SchoofSplitGcdPrefix.parentCanonical ctx,
    (checks ctx input nonunit proper).2.2.1] using same

theorem quotient_mod_nonzero (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) :
    (quotient ctx input).getLast (quotient_nonempty ctx input nonunit proper)%(p:Int)≠0 := by
  intro zero
  apply quotient_leading_nonzero ctx input nonunit proper
  rw [← cast_mod p _,zero]
  exact Int.cast_zero

theorem division_work (ctx : Context p height width) (input values : List Int)
    (proper : factor ctx input≠ctx.initial++[1])
    (valuesCanonical : normalizeFieldArray p values=values) (valuesLength : values.length≤ctx.initial.length+1) :
    SchoofDivisionWrapperWork.cost p (lower ctx input) values (lead ctx input) (inverse ctx input) (inverse_law ctx input)≤
      SchoofPolynomialEuclidWork.divisionBudget height (ctx.initial.length+1) := by
  apply SchoofPolynomialEuclidWork.division_cost_uniform p height (ctx.initial.length+1) ctx.within
    (lower ctx input) values (lead ctx input) (inverse ctx input) (inverse_law ctx input)
    (canonical_cells p (Fact.out : Nat.Prime p).pos _ valuesCanonical) (divisor_cells ctx input)
    (SchoofReferenceProductWork.inverse_canonical p _ _) valuesLength
  rw [encoding]
  exact (factor_short ctx input proper).le

noncomputable def cost (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) : Nat :=
  SchoofDivisionWrapperWork.cost p (lower ctx input) (ctx.initial++[1]) (lead ctx input) (inverse ctx input) (inverse_law ctx input)+
    SchoofKaratsubaBitBudget.normalizedCost (!ctx.csharp) p (factor ctx input) (quotient ctx input)+
    SchoofPolynomialInverseWork.comparisonCost
      (SchoofNewtonCanonicalStep.product true p (factor ctx input) (quotient ctx input)) (ctx.initial++[1])+
    SchoofDivisionWrapperWork.cost p (lower ctx input) input (lead ctx input) (inverse ctx input) (inverse_law ctx input)+
    SchoofSchoolbookWork.charge (lead ctx input) p+
    SchoofSchoolbookWork.charge ((quotient ctx input).getLast (quotient_nonempty ctx input nonunit proper)) p+32

def budget (height degree : Nat) : Nat :=
  2*SchoofPolynomialEuclidWork.divisionBudget height (degree+1)+multiplicationBudget height (degree+1)+
    SchoofPolynomialInverseWork.comparisonBudget height (degree+1)+2*(2*height+1)^2+32

theorem complete_cost (ctx : Context p height width) (input : List Int)
    (inputCanonical : normalizeFieldArray p input=input) (inputLength : input.length≤ctx.initial.length)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) :
    cost ctx input nonunit proper≤budget height ctx.initial.length := by
  have parent := division_work ctx input (ctx.initial++[1]) proper (SchoofSplitGcdPrefix.parentCanonical ctx)
    (by simp only [List.length_append,List.length_singleton]; exact le_rfl)
  have norm := division_work ctx input input proper inputCanonical (inputLength.trans (Nat.le_succ _))
  have product := normalized_cost_bound (!ctx.csharp) p height (ctx.initial.length+1) ctx.within _ _
    (factor_bounded ctx input proper) (quotient_bounded ctx input nonunit proper)
  have parentCells := canonical_cells p (Fact.out : Nat.Prime p).pos _ (SchoofSplitGcdPrefix.parentCanonical ctx)
  have comparison := SchoofPolynomialInverseWork.comparison_cost_bound p height (ctx.initial.length+1) ctx.within
    (ctx.initial++[1]) (ctx.initial++[1]) parentCells parentCells
    (by simp only [List.length_append,List.length_singleton]; exact le_rfl) (by simp only [List.length_append,List.length_singleton]; exact le_rfl)
  have leadBits : (lead ctx input).natAbs.size≤height :=
    (factor_bounded ctx input proper).2 _ (List.getLast_mem (nonempty ctx input))
  have topBits : ((quotient ctx input).getLast (quotient_nonempty ctx input nonunit proper)).natAbs.size≤height :=
    (quotient_bounded ctx input nonunit proper).2 _ (List.getLast_mem _)
  have leadWork := SchoofSubtractionRowWork.charge_of_sizes (lead ctx input) p height height leadBits (Nat.size_le.mpr ctx.within)
  have topWork := SchoofSubtractionRowWork.charge_of_sizes ((quotient ctx input).getLast (quotient_nonempty ctx input nonunit proper)) p
    height height topBits (Nat.size_le.mpr ctx.within)
  have equal : height+height+1=2*height+1 := by omega
  rw [equal] at leadWork topWork
  unfold cost budget
  rw [native_reconstruction ctx input nonunit proper]
  omega

theorem all_guards_accept (ctx : Context p height width) (input : List Int)
    (nonunit : factor ctx input≠[1]) (proper : factor ctx input≠ctx.initial++[1]) :
    (division ctx input (ctx.initial++[1])).2=[] ∧
      SchoofNewtonCanonicalStep.product true p (factor ctx input) (quotient ctx input)=ctx.initial++[1] ∧
      (division ctx input input).2=[] ∧ 1<(factor ctx input).length ∧ 1<(quotient ctx input).length ∧
      lead ctx input%(p:Int)≠0 ∧
      (quotient ctx input).getLast (quotient_nonempty ctx input nonunit proper)%(p:Int)≠0 :=
  ⟨(checks ctx input nonunit proper).1,native_reconstruction ctx input nonunit proper,
    (checks ctx input nonunit proper).2.1,factor_long ctx input nonunit,
    (checks ctx input nonunit proper).2.2.2.1,leading_mod_nonzero ctx input,quotient_mod_nonzero ctx input nonunit proper⟩

end Cryptopals.SchoofFactorValidationWork
