import SEAKernelGcdLoopWork

set_option autoImplicit false
set_option Elab.async false

/-! The extended inverse loop, including every coefficient update, with
a raw original left kernel. Canonical coefficient arrays and the existing
length potential are preserved. No canonical original modulus is assumed. -/
namespace Cryptopals.SEABezoutRawEuclidWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofPolynomialArrayBounds
open SchoofPolynomialArithmeticWork SchoofPolynomialEuclidExecution

def roundBudget (fieldBits inputBits width : Nat) : Nat :=
  SEAKernelGcdLoopWork.divisionBudget fieldBits inputBits width+differenceBudget fieldBits width+8

def budget (p coefficientBits modulusLength valueLength : Nat) : Nat :=
  valueLength*roundBudget p.size (p.size+coefficientBits+1) (max valueLength (modulusLength+1))+1

theorem stage_cost_bound (skip : Bool) (p fieldBits inputBits width : Nat) [Fact (Nat.Prime p)]
    (within : p<2^fieldBits) (oldR initial oldC coefficient : List Int) (lead inverse : Int)
    (law : (lead : ZMod p)*(inverse : ZMod p)=1) (found : manualInverseInt p lead=some inverse)
    (valid : Potential width oldR (initial++[lead]) oldC coefficient)
    (oldBound : SEASeriesReductionWork.Bounded oldR inputBits)
    (rightCanonical : normalizeFieldArray p (initial++[lead])=initial++[lead])
    (oldCoefficientCanonical : normalizeFieldArray p oldC=oldC)
    (coefficientCanonical : normalizeFieldArray p coefficient=coefficient) :
    let division := sourceDivisionResult p initial oldR lead inverse law
    SchoofDivisionWrapperWork.cost p initial oldR lead inverse law+
      differenceCost skip p oldC division.1 coefficient+8 ≤ roundBudget fieldBits inputBits width := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  obtain ⟨oldSize,rightSize,oldCoefficientSize,coefficientSize⟩ := potential_sizes width oldR (initial++[lead]) oldC coefficient valid
  have divisionCost := SEAKernelGcdLoopWork.complete_division_cost p fieldBits inputBits width within initial oldR lead inverse law
    oldBound (canonical_cells p positive _ rightCanonical)
    (SchoofDivisionWrapperWork.manual_inverse_canonical p positive lead inverse found) oldSize rightSize
  have quotientSize := quotient_length p initial oldR lead inverse law
  have quotientCanonical := sourceDivisionResult_quotient_canonical p initial oldR lead inverse law
  have productSize := product_potential p width oldR initial oldC coefficient lead inverse law valid
  have coefficientCost := difference_cost_bound skip p fieldBits width positive within oldC
    (sourceDivisionResult p initial oldR lead inverse law).1 coefficient oldCoefficientSize
    (by omega) coefficientSize (by omega) (canonical_cells p positive oldC oldCoefficientCanonical)
    (canonical_cells p positive _ quotientCanonical) (canonical_cells p positive coefficient coefficientCanonical)
  unfold roundBudget
  dsimp only
  omega

theorem complete_cost (skip : Bool) (p fieldBits inputBits width : Nat) [Fact (Nat.Prime p)]
    (within : p<2^fieldBits) (envelope : fieldBits ≤ inputBits) (oldR right oldC coefficient : List Int)
    (canonical : normalizeFieldArray p right=right) (valid : Potential width oldR right oldC coefficient)
    (oldBound : SEASeriesReductionWork.Bounded oldR inputBits)
    (oldCoefficientCanonical : normalizeFieldArray p oldC=oldC)
    (coefficientCanonical : normalizeFieldArray p coefficient=coefficient) :
    (run skip p oldR right oldC coefficient canonical).cost ≤ right.length*roundBudget fieldBits inputBits width+1 := by
  fun_induction run skip p oldR right oldC coefficient canonical with
  | case1 => simp only [List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | case2 oldR right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      have stage := stage_cost_bound skip p fieldBits inputBits width within oldR initial oldC coefficient lead inverse law found
        (by simpa only [decomposition] using valid) oldBound (by simpa only [decomposition] using canonical)
        oldCoefficientCanonical coefficientCanonical
      have next := next_potential p width oldR initial oldC coefficient lead inverse law (by simpa only [decomposition] using valid)
      dsimp only at next
      rw [decomposition] at next
      have nextBound := SEAKernelGcdLoopWork.canonical_input_bits p fieldBits inputBits (Fact.out : Nat.Prime p).pos
        within envelope right canonical
      have laterBound := ih next nextBound coefficientCanonical (source_difference_canonical p oldC product)
      change SchoofDivisionWrapperWork.cost p initial oldR lead inverse law+
        differenceCost skip p oldC division.1 coefficient+8 ≤ roundBudget fieldBits inputBits width at stage
      have count := Nat.mul_le_mul_right (roundBudget fieldBits inputBits width) (show division.2.length+1≤right.length by omega)
      rw [Nat.add_mul,Nat.one_mul] at count
      change later.cost+SchoofDivisionWrapperWork.cost p initial oldR lead inverse law+differenceCost skip p oldC division.1 coefficient+8 ≤ _
      change later.cost ≤ division.2.length*roundBudget fieldBits inputBits width+1 at laterBound
      omega

theorem final_coefficient_canonical (skip : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (oldR right oldC coefficient : List Int) (canonical : normalizeFieldArray p right=right)
    (oldCoefficientCanonical : normalizeFieldArray p oldC=oldC)
    (coefficientCanonical : normalizeFieldArray p coefficient=coefficient) :
    normalizeFieldArray p (run skip p oldR right oldC coefficient canonical).finalC=
      (run skip p oldR right oldC coefficient canonical).finalC := by
  fun_induction run skip p oldR right oldC coefficient canonical with
  | case1 => exact oldCoefficientCanonical
  | case2 oldR right oldC coefficient canonical empty initial lead decomposition nonzero witness inverse found law
      division product nextCoefficient shorter nextCanonical later divisionCost coefficientCost ih =>
      exact ih coefficientCanonical (source_difference_canonical p oldC product)

theorem complete_initial_cost (skip : Bool) (p coefficientBits : Nat) [Fact (Nat.Prime p)] (modulus value : List Int)
    (canonical : normalizeFieldArray p value=value) (bounded : SEASeriesReductionWork.Bounded modulus coefficientBits) :
    (run skip p modulus value [] [1] canonical).cost ≤ budget p coefficientBits modulus.length value.length := by
  exact complete_cost skip p p.size (p.size+coefficientBits+1) (max value.length (modulus.length+1))
    (Nat.size_le.mp (Nat.le_refl p.size)) (by omega) modulus value [] [1] canonical (initial_potential modulus value)
    (fun cell member => (bounded cell member).trans (by omega)) rfl (SchoofPolynomialEuclidWork.one_canonical p)

end Cryptopals.SEABezoutRawEuclidWork
