import SEABezoutRawDivisionLoop
import SEAKernelGcdRawFinish

set_option autoImplicit false
set_option Elab.async false

/-! The actual division wrapper for a raw monic kernel. Its leading one
has the proved manual inverse one. Include input reduction, all generated
division rows, quotient allocation/normalization and actual trim work;
no canonical divisor or successful division transcript is a premise. -/
namespace Cryptopals.SEABezoutRawDivisionWork

open SchoofIntBridge SchoofCanonicalCoefficients

def budget (p dividendBits divisorBits count degree : Nat) : Nat :=
  (count-degree)*SEABezoutRawDivisionLoop.perRowBudget p.size divisorBits degree+
    count*((dividendBits+p.size+1)^2+2+(2*p.size+1)^2+2+4)+EuclidInverseWork.inverseBudget p.size+9

theorem manual_route (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) :
    manualInverseInt p 1=some 1 ∧
      SchoofDivisionWrapperWork.result p initial input 1 1 (by simp)=sourceDivisionResult p initial input 1 1 (by simp) :=
  ⟨SEAKernelGcdRawFinish.manual_inverse_one p,SchoofDivisionWrapperWork.result_exact p initial input 1 1 (by simp)⟩

theorem complete_cost (p dividendBits divisorBits : Nat) [Fact (Nat.Prime p)] (initial input : List Int)
    (inputBound : SEASeriesReductionWork.Bounded input dividendBits)
    (divisorBound : SEASeriesReductionWork.Bounded (initial++[1]) divisorBits) :
    SchoofDivisionWrapperWork.cost p initial input 1 1 (by simp) ≤ budget p dividendBits divisorBits input.length initial.length := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  have within : p<2^p.size := Nat.size_le.mp (Nat.le_refl p.size)
  have inverseBound := EuclidInverseWork.wrapper_cost_bound 1 p p.size positive
    (by have bound := (Fact.out : Nat.Prime p).one_lt; omega) within
  have preparedBound := normalizeFieldArray_length_le p input
  have initialCost := SchoofDivisionWrapperWork.normalization_pointwise p p.size dividendBits within input inputBound
  have initialTrim := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p input)
  rw [show (reduceIntegerCoefficients p input).length=input.length by simp [reduceIntegerCoefficients]] at initialTrim
  have quotientBound := SchoofDivisionWrapperWork.quotient_length_bound p initial input 1 1 (by simp)
  have quotientValid := SchoofDivisionWrapperWork.quotient_canonical p initial input 1 1 (by simp)
  have finalCost := SchoofDivisionWrapperWork.normalization_canonical p p.size within _ quotientValid
  have finalTrim := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p
    (SchoofDivisionWrapperWork.execute p initial input 1 1 (by simp)).quotient)
  rw [show (reduceIntegerCoefficients p (SchoofDivisionWrapperWork.execute p initial input 1 1 (by simp)).quotient).length=
      (SchoofDivisionWrapperWork.execute p initial input 1 1 (by simp)).quotient.length by
        simp [reduceIntegerCoefficients]] at finalTrim
  have core := SEABezoutRawDivisionLoop.complete_cost p initial 1 1 (by simp) p.size divisorBits within
    (normalizeFieldArray p input) (List.replicate ((normalizeFieldArray p input).length-initial.length) (0 : Int))
    (by simp) (by intro index within _; simp) (normalized_canonical p positive input) divisorBound
    ⟨by omega,by exact_mod_cast (Fact.out : Nat.Prime p).one_lt⟩
  change (SchoofDivisionWrapperWork.execute p initial input 1 1 (by simp)).cost ≤ _ at core
  have lengthDifference : (normalizeFieldArray p input).length-initial.length ≤ input.length-initial.length :=
    Nat.sub_le_sub_right preparedBound _
  have rowProduct := Nat.mul_le_mul_right (SEABezoutRawDivisionLoop.perRowBudget p.size divisorBits initial.length) lengthDifference
  have quotientProduct := Nat.mul_le_mul_right ((2*p.size+1)^2+2) quotientBound
  unfold SchoofDivisionWrapperWork.cost budget
  dsimp only
  simp only [show (1 : Int).toNat=1 by decide,Nat.mul_add] at *
  omega

theorem returned_remainder_canonical (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) :
    normalizeFieldArray p (sourceDivisionResult p initial input 1 1 (by simp)).2=
      (sourceDivisionResult p initial input 1 1 (by simp)).2 :=
  sourceDivisionResult_remainder_canonical p initial input 1 1 (by simp)

theorem returned_remainder_short (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) :
    (sourceDivisionResult p initial input 1 1 (by simp)).2.length<(initial++[1]).length :=
  (sourceDivisionResult_certificate p initial input 1 1 (by simp)).2

end Cryptopals.SEABezoutRawDivisionWork
