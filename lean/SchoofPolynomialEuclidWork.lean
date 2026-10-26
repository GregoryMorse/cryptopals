import SchoofPolynomialEuclidExecution

set_option autoImplicit false

/-! Whole source-loop work from the generated Euclid execution. Bounds
include each discarded coefficient update and every terminal/nonunit
path. Sharp coefficient length potentials make the bounds uniform in
the original input sizes and field bit width. -/
namespace Cryptopals.SchoofPolynomialEuclidWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofPolynomialArrayBounds
open SchoofPolynomialArithmeticWork SchoofPolynomialEuclidExecution

def divisionBudget (bits limit : Nat) : Nat :=
  limit*SchoofDivisionLoopWork.perRowBudget bits limit +
    limit*(2*((2*bits+1)^2+2)+4)+EuclidInverseWork.inverseBudget bits+9

theorem per_row_monotone (bits small large : Nat) (within : small ≤ large) :
    SchoofDivisionLoopWork.perRowBudget bits small ≤ SchoofDivisionLoopWork.perRowBudget bits large := by
  have multiplied := Nat.mul_le_mul_right (SchoofSubtractionRowWork.updateBudget bits) (Nat.add_le_add_right within 1)
  unfold SchoofDivisionLoopWork.perRowBudget
  omega

theorem division_cost_uniform (p bits limit : Nat) [Fact (Nat.Prime p)] (within : p<2^bits)
    (initial input : List Int) (lead inverse : Int) (law : (lead : ZMod p)*(inverse : ZMod p)=1)
    (inputValid : Canonical p input) (divisorValid : Canonical p (initial ++ [lead])) (inverseValid : Cell p inverse)
    (inputBound : input.length ≤ limit) (divisorBound : (initial ++ [lead]).length ≤ limit) :
    SchoofDivisionWrapperWork.cost p initial input lead inverse law ≤ divisionBudget bits limit := by
  have source := SchoofDivisionWrapperWork.cost_bound p bits bits within initial input lead inverse law
    (fun value member => Nat.size_le.mpr ((cell_nat_abs p value (inputValid value member)).trans within)) divisorValid inverseValid
  have degree : initial.length ≤ limit := by simp only [List.length_append,List.length_singleton] at divisorBound; omega
  have rows := per_row_monotone bits initial.length limit degree
  have count : input.length-initial.length ≤ limit := by omega
  have rowProduct := Nat.mul_le_mul count rows
  have normalizeProduct := Nat.mul_le_mul_right (2*((2*bits+1)^2+2)+4) inputBound
  unfold SchoofDivisionWrapperWork.budget at source
  unfold divisionBudget
  have same : (bits+bits+1)^2+2+(2*bits+1)^2+2+4 = 2*((2*bits+1)^2+2)+4 := by ring
  rw [same] at source
  omega

def roundBudget (bits limit : Nat) : Nat := divisionBudget bits limit + differenceBudget bits limit + 8

theorem stage_cost_bound (skip : Bool) (p bits limit : Nat) [Fact (Nat.Prime p)] (within : p<2^bits)
    (oldR initial oldC coefficient : List Int) (lead inverse : Int)
    (law : (lead : ZMod p)*(inverse : ZMod p)=1) (found : manualInverseInt p lead = some inverse)
    (valid : Potential limit oldR (initial ++ [lead]) oldC coefficient)
    (oldCanonical : normalizeFieldArray p oldR = oldR)
    (rightCanonical : normalizeFieldArray p (initial ++ [lead]) = initial ++ [lead])
    (oldCoefficientCanonical : normalizeFieldArray p oldC = oldC)
    (coefficientCanonical : normalizeFieldArray p coefficient = coefficient) :
    let division := sourceDivisionResult p initial oldR lead inverse law
    SchoofDivisionWrapperWork.cost p initial oldR lead inverse law +
      differenceCost skip p oldC division.1 coefficient+8 ≤ roundBudget bits limit := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  obtain ⟨oldSize,rightSize,oldCoefficientSize,coefficientSize⟩ := potential_sizes limit oldR (initial ++ [lead]) oldC coefficient valid
  have divisionCost := division_cost_uniform p bits limit within initial oldR lead inverse law
    (canonical_cells p positive oldR oldCanonical) (canonical_cells p positive _ rightCanonical)
    (SchoofDivisionWrapperWork.manual_inverse_canonical p positive lead inverse found) oldSize rightSize
  have quotientSize := quotient_length p initial oldR lead inverse law
  have quotientCanonical := sourceDivisionResult_quotient_canonical p initial oldR lead inverse law
  have productSize := product_potential p limit oldR initial oldC coefficient lead inverse law valid
  have coefficientCost := difference_cost_bound skip p bits limit positive within oldC
    (sourceDivisionResult p initial oldR lead inverse law).1 coefficient oldCoefficientSize
    (by omega) coefficientSize (by omega) (canonical_cells p positive oldC oldCoefficientCanonical)
    (canonical_cells p positive _ quotientCanonical) (canonical_cells p positive coefficient coefficientCanonical)
  unfold roundBudget
  dsimp only
  omega

variable (skip : Bool) (p : Nat) [Fact (Nat.Prime p)]

theorem cost_bound (bits limit : Nat) (within : p<2^bits) (oldR right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right = right)
    (valid : Potential limit oldR right oldC coefficient)
    (oldCanonical : normalizeFieldArray p oldR = oldR)
    (oldCoefficientCanonical : normalizeFieldArray p oldC = oldC)
    (coefficientCanonical : normalizeFieldArray p coefficient = coefficient) :
    (run skip p oldR right oldC coefficient canonical).cost ≤ right.length*roundBudget bits limit+1 := by
  fun_induction run skip p oldR right oldC coefficient canonical with
  | case1 => simp only [List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | case2 oldR right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      have stage := stage_cost_bound skip p bits limit within oldR initial oldC coefficient lead inverse law found
        (by simpa only [decomposition] using valid) oldCanonical (by simpa only [decomposition] using canonical)
        oldCoefficientCanonical coefficientCanonical
      change divisionCost+coefficientCost+8 ≤ roundBudget bits limit at stage
      have nextValid := next_potential p limit oldR initial oldC coefficient lead inverse law (by simpa only [decomposition] using valid)
      dsimp only at nextValid
      rw [decomposition] at nextValid
      have laterBound := ih nextValid canonical coefficientCanonical (source_difference_canonical p oldC product)
      have multiplied := Nat.mul_le_mul_right (roundBudget bits limit) (show division.2.length+1 ≤ right.length by omega)
      dsimp only [later,divisionCost,coefficientCost] at *
      rw [Nat.add_mul,Nat.one_mul] at multiplied
      omega

theorem gcd_cost_le (oldR right oldC coefficient : List Int) (canonical : normalizeFieldArray p right = right) :
    (run skip p oldR right oldC coefficient canonical).gcdCost ≤ (run skip p oldR right oldC coefficient canonical).cost := by
  fun_induction run skip p oldR right oldC coefficient canonical with
  | case1 => exact le_refl _
  | case2 oldR right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      dsimp only [later] at *
      omega

theorem gcd_cost_bound (bits limit : Nat) (within : p<2^bits) (oldR right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right = right)
    (valid : Potential limit oldR right oldC coefficient)
    (oldCanonical : normalizeFieldArray p oldR = oldR)
    (oldCoefficientCanonical : normalizeFieldArray p oldC = oldC)
    (coefficientCanonical : normalizeFieldArray p coefficient = coefficient) :
    (run skip p oldR right oldC coefficient canonical).gcdCost ≤ right.length*(divisionBudget bits limit+2)+1 := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  fun_induction run skip p oldR right oldC coefficient canonical with
  | case1 => simp only [List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | case2 oldR right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      obtain ⟨oldSize,rightSize,oldCoefficientSize,coefficientSize⟩ := potential_sizes limit oldR right oldC coefficient valid
      have stage := division_cost_uniform p bits limit within initial oldR lead inverse law
        (canonical_cells p positive oldR oldCanonical) (canonical_cells p positive _ (by simpa only [decomposition] using canonical))
        (SchoofDivisionWrapperWork.manual_inverse_canonical p positive lead inverse found) oldSize (by simpa only [decomposition] using rightSize)
      have nextValid := next_potential p limit oldR initial oldC coefficient lead inverse law (by simpa only [decomposition] using valid)
      dsimp only at nextValid
      rw [decomposition] at nextValid
      have laterBound := ih nextValid canonical coefficientCanonical (source_difference_canonical p oldC product)
      have multiplied := Nat.mul_le_mul_right (divisionBudget bits limit+2) (show division.2.length+1 ≤ right.length by omega)
      dsimp only [later,divisionCost] at *
      rw [Nat.add_mul,Nat.one_mul] at multiplied
      omega

def initialLimit (modulus value : List Int) : Nat := max value.length (modulus.length+1)

theorem one_canonical : normalizeFieldArray p [1] = [1] := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  have two : 2≤p := (Fact.out : Nat.Prime p).two_le
  simp only [normalizeFieldArray,reduceIntegerCoefficients,List.map_cons,List.map_nil,
    Int.emod_eq_of_lt (by omega : (0:Int)≤1) (by omega : (1:Int)<p),trimIntegerHighZeros]
  decide

theorem initial_cost_bound (bits : Nat) (within : p<2^bits) (modulus value : List Int)
    (modulusCanonical : normalizeFieldArray p modulus = modulus)
    (valueCanonical : normalizeFieldArray p value = value) :
    (run skip p modulus value [] [1] valueCanonical).cost ≤
      value.length*roundBudget bits (initialLimit modulus value)+1 := by
  exact cost_bound skip p bits (initialLimit modulus value) within modulus value [] [1] valueCanonical
    (initial_potential modulus value) modulusCanonical rfl (one_canonical p)

theorem all_initial_sizes (modulus value : List Int) (valueCanonical : normalizeFieldArray p value = value) :
    ∀ state ∈ (run skip p modulus value [] [1] valueCanonical).states,
      state.oldR.length ≤ initialLimit modulus value ∧ state.right.length ≤ initialLimit modulus value ∧
      state.oldC.length ≤ initialLimit modulus value ∧ state.coefficient.length ≤ initialLimit modulus value := by
  intro state member
  exact potential_sizes _ _ _ _ _ (states_potential skip p (initialLimit modulus value) modulus value [] [1]
    valueCanonical (initial_potential modulus value) state member)

theorem all_initial_canonical (modulus value : List Int)
    (modulusCanonical : normalizeFieldArray p modulus = modulus)
    (valueCanonical : normalizeFieldArray p value = value) :
    ∀ state ∈ (run skip p modulus value [] [1] valueCanonical).states,
      normalizeFieldArray p state.oldR = state.oldR ∧ normalizeFieldArray p state.right = state.right ∧
      normalizeFieldArray p state.oldC = state.oldC ∧ normalizeFieldArray p state.coefficient = state.coefficient :=
  states_canonical skip p modulus value [] [1] valueCanonical modulusCanonical rfl (one_canonical p)

end Cryptopals.SchoofPolynomialEuclidWork
