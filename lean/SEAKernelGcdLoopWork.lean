import SchoofPolynomialGcdWork
import SEASeriesReductionWork

set_option autoImplicit false
set_option Elab.async false

/-! A plain Euclid-loop bound allowing the original left coefficient
buffer to be noncanonical. The actual first division normalizes it;
every later left input is the preceding canonical divisor. No successful
gcd, execution transcript or intermediate height is a caller premise. -/
namespace Cryptopals.SEAKernelGcdLoopWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofPolynomialArrayBounds
open SchoofPolynomialEuclidExecution SchoofPolynomialEuclidWork

def divisionBudget (height inputBits width : Nat) : Nat :=
  width*SchoofDivisionLoopWork.perRowBudget height width+
    width*((inputBits+height+1)^2+2+(2*height+1)^2+2+4)+EuclidInverseWork.inverseBudget height+9

def budget (height inputBits width rightLength : Nat) : Nat :=
  rightLength*(divisionBudget height inputBits width+2)+1

theorem complete_division_cost (p height inputBits width : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial input : List Int) (lead inverse : Int) (law : (lead : ZMod p)*(inverse : ZMod p)=1)
    (bounded : SEASeriesReductionWork.Bounded input inputBits)
    (divisorValid : Canonical p (initial++[lead])) (inverseValid : Cell p inverse)
    (inputLength : input.length ≤ width) (divisorLength : (initial++[lead]).length ≤ width) :
    SchoofDivisionWrapperWork.cost p initial input lead inverse law ≤ divisionBudget height inputBits width := by
  have actual := SchoofDivisionWrapperWork.cost_bound p height inputBits within initial input lead inverse law
    bounded divisorValid inverseValid
  have degree : initial.length ≤ width := by simp only [List.length_append,List.length_singleton] at divisorLength; omega
  have rows := per_row_monotone height initial.length width degree
  have count : input.length-initial.length ≤ width := by omega
  have rowProduct := Nat.mul_le_mul count rows
  have normalization := Nat.mul_le_mul_right ((inputBits+height+1)^2+2+(2*height+1)^2+2+4) inputLength
  unfold SchoofDivisionWrapperWork.budget at actual
  unfold divisionBudget
  omega

theorem canonical_input_bits (p height inputBits : Nat) (positive : 0<p) (within : p<2^height)
    (envelope : height ≤ inputBits) (values : List Int) (canonical : normalizeFieldArray p values=values) :
    SEASeriesReductionWork.Bounded values inputBits := by
  intro value member
  exact SchoofCrtStepWork.canonical_bits value p inputBits (canonical_cells p positive values canonical value member)
    ((Nat.size_le.mpr within).trans envelope)

theorem complete_core_cost (skip : Bool) (p height inputBits width : Nat) [Fact (Nat.Prime p)]
    (within : p<2^height) (envelope : height ≤ inputBits) (left right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right=right) (leftLength : left.length ≤ width) (rightLength : right.length ≤ width)
    (bounded : SEASeriesReductionWork.Bounded left inputBits) :
    (run skip p left right oldC coefficient canonical).gcdCost ≤ budget height inputBits width right.length := by
  fun_induction run skip p left right oldC coefficient canonical with
  | case1 => simp only [budget,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | case2 left right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      have divisorValid : Canonical p (initial++[lead]) := by
        rw [decomposition]
        exact canonical_cells p (Fact.out : Nat.Prime p).pos right canonical
      have divisionBound := complete_division_cost p height inputBits width within initial left lead inverse law bounded
        divisorValid (SchoofDivisionWrapperWork.manual_inverse_canonical p (Fact.out : Nat.Prime p).pos lead inverse found)
        leftLength (by rw [decomposition]; exact rightLength)
      have child := ih rightLength (by omega) (canonical_input_bits p height inputBits
        (Fact.out : Nat.Prime p).pos within envelope right canonical)
      have count := Nat.mul_le_mul_right (divisionBudget height inputBits width+2)
        (show division.2.length+1 ≤ right.length by omega)
      unfold budget at child ⊢
      rw [Nat.add_mul,Nat.one_mul] at count
      change later.gcdCost+SchoofDivisionWrapperWork.cost p initial left lead inverse law+2 ≤ _
      change later.gcdCost ≤ division.2.length*(divisionBudget height inputBits width+2)+1 at child
      omega

theorem final_width (skip : Bool) (p width : Nat) [Fact (Nat.Prime p)] (left right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right=right) (leftLength : left.length ≤ width) (rightLength : right.length ≤ width) :
    (run skip p left right oldC coefficient canonical).finalR.length ≤ width := by
  fun_induction run skip p left right oldC coefficient canonical with
  | case1 => exact leftLength
  | case2 left right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      exact ih rightLength (by omega)

theorem final_canonical_nonempty (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right=right) (nonempty : right≠[]) :
    normalizeFieldArray p (run skip p left right oldC coefficient canonical).finalR=
      (run skip p left right oldC coefficient canonical).finalR := by
  fun_induction run skip p left right oldC coefficient canonical with
  | case1 => contradiction
  | case2 left right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      exact final_canonical skip p right division.2 coefficient nextCoefficient nextCanonical canonical

theorem core_exact_nonempty (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (left right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right=right) (nonempty : right≠[]) :
    normalizeFieldArray p (sourceGcdNormalized p left right)=
      (run skip p left right oldC coefficient canonical).finalR := by
  have polynomial := (sourceGcdNormalized_correct p left right).symm.trans
    (gcd_correct skip p left right oldC coefficient canonical)
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p _ _ polynomial
  rw [final_canonical_nonempty skip p left right oldC coefficient canonical nonempty] at arrays
  exact arrays

end Cryptopals.SEAKernelGcdLoopWork
