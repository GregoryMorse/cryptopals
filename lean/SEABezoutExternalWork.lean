import SEABezoutSchoolbookWork
import SEABezoutRawFinishWork

set_option autoImplicit false
set_option Elab.async false

/-! The external certificate's separately executed schoolbook product,
division, remainder-one test, schoolbook reconstruction and equality.
Its complete cost includes the rejected remainder prefix. -/
namespace Cryptopals.SEABezoutExternalWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofPolynomialArrayBounds SchoofPolynomialArithmeticWork SchoofPolynomialInverseWork
open SEAKernelGcdRawFinish

structure Report where
  accepted : Bool
  cost : Nat

noncomputable def verify (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low value inverse : List Int) : Report :=
  let product := multiplyIntegerLoops p value inverse
  let division := sourceDivisionResult p low product 1 1 (by simp)
  let before := SEABezoutSchoolbookWork.cost skip p value inverse+
    SchoofDivisionWrapperWork.cost p low product 1 1 (by simp)+comparisonCost division.2 [1]
  if division.2=[1] then
    let rebuilt := multiplyIntegerLoops p (kernel low) division.1
    let reconstructed := sourceIntegerAdd p rebuilt [1]
    ⟨decide (reconstructed=product),before+SEABezoutSchoolbookWork.cost skip p (kernel low) division.1+
      addCost p rebuilt [1]+comparisonCost reconstructed product+5⟩
  else ⟨false,before+1⟩

def budget (p coefficientBits limit : Nat) : Nat :=
  2*SEABezoutSchoolbookWork.budget p (p.size+coefficientBits+1) (wide limit)+
    SEABezoutRawFinishWork.divisionBudget p coefficientBits (wide limit)+
    addBudget p.size (wide limit)+2*comparisonBudget p.size (wide limit)+5

theorem complete_cost (skip : Bool) (p coefficientBits limit : Nat) [Fact (Nat.Prime p)]
    (low value inverse : List Int) (parentBound : (kernel low).length ≤ limit)
    (valueBound : value.length ≤ limit) (inverseBound : inverse.length ≤ limit)
    (rawBound : SEASeriesReductionWork.Bounded (kernel low) coefficientBits)
    (valueCanonical : normalizeFieldArray p value=value) (inverseCanonical : normalizeFieldArray p inverse=inverse) :
    (verify skip p low value inverse).cost ≤ budget p coefficientBits limit := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  have within : p<2^p.size := Nat.size_le.mp (Nat.le_refl p.size)
  have heightWithin : p<2^(p.size+coefficientBits+1) :=
    within.trans_le (Nat.pow_le_pow_right (by decide) (by omega))
  let product := multiplyIntegerLoops p value inverse
  let division := sourceDivisionResult p low product 1 1 (by simp)
  let rebuilt := multiplyIntegerLoops p (kernel low) division.1
  let reconstructed := sourceIntegerAdd p rebuilt [1]
  have valueValid := canonical_cells p positive value valueCanonical
  have inverseValid := canonical_cells p positive inverse inverseCanonical
  have productCanonical := product_canonical p value inverse
  have productValid := canonical_cells p positive product productCanonical
  have productBound : product.length ≤ wide limit := by
    have bound := product_length p value inverse
    change product.length ≤ _ at bound
    split_ifs at bound <;> unfold wide <;> omega
  have quotientCanonical := sourceDivisionResult_quotient_canonical p low product 1 1 (by simp)
  have quotientValid := canonical_cells p positive division.1 quotientCanonical
  have quotientBound : division.1.length ≤ wide limit := by
    have bound := quotient_length p low product 1 1 (by simp)
    change division.1.length ≤ _ at bound
    omega
  have remainderCanonical := sourceDivisionResult_remainder_canonical p low product 1 1 (by simp)
  have remainderValid := canonical_cells p positive division.2 remainderCanonical
  have remainderBound : division.2.length ≤ wide limit := by
    have short := (sourceDivisionResult_certificate p low product 1 1 (by simp)).2
    change division.2.length<(kernel low).length at short
    unfold wide
    omega
  have rebuiltCanonical := product_canonical p (kernel low) division.1
  have rebuiltValid := canonical_cells p positive rebuilt rebuiltCanonical
  have rebuiltBound : rebuilt.length ≤ wide limit := by
    change (multiplyIntegerLoops p (kernel low) division.1).length ≤ _
    rw [SEABezoutSchoolbookWork.product_comm p (kernel low)]
    exact (quotient_product_length p low product 1 1 (by simp)).trans productBound
  have reconstructedCanonical := source_add_canonical p rebuilt [1]
  have reconstructedValid := canonical_cells p positive reconstructed reconstructedCanonical
  have reconstructedBound : reconstructed.length ≤ wide limit := by
    have bound := source_add_length p rebuilt [1]
    change reconstructed.length ≤ _ at bound
    simp only [List.length_singleton] at bound
    unfold wide at *
    omega
  have oneValid := canonical_cells p positive [1] (SchoofPolynomialEuclidWork.one_canonical p)
  have widen : limit ≤ wide limit := by unfold wide; omega
  have firstProduct := SEABezoutSchoolbookWork.complete_cost skip p (p.size+coefficientBits+1) (wide limit) value inverse
    (SchoofSignedProductWork.canonical_bounded p _ _ heightWithin value valueValid (valueBound.trans widen))
    (SchoofSignedProductWork.canonical_bounded p _ _ heightWithin inverse inverseValid (inverseBound.trans widen))
  have divisionCost := SEABezoutRawFinishWork.uniform_division_cost p coefficientBits (wide limit) low product productCanonical rawBound
    productBound (parentBound.trans widen)
  have secondProduct := SEABezoutSchoolbookWork.complete_cost skip p (p.size+coefficientBits+1) (wide limit) (kernel low) division.1
    ⟨parentBound.trans widen,fun cell member => (rawBound cell member).trans (by omega)⟩
    (SchoofSignedProductWork.canonical_bounded p _ _ heightWithin division.1 quotientValid quotientBound)
  have additionCost := add_cost_bound p p.size positive within rebuilt [1] rebuiltValid oneValid
  have additionProduct := Nat.mul_le_mul_right ((2*p.size+1)^2+(2*p.size+2)^2+6)
    (show max rebuilt.length [1].length ≤ wide limit by simp only [List.length_singleton]; unfold wide at *; omega)
  have firstCheck := comparison_cost_bound p p.size (wide limit) within division.2 [1] remainderValid oneValid remainderBound
    (by simp only [List.length_singleton,wide]; omega)
  have secondCheck := comparison_cost_bound p p.size (wide limit) within reconstructed product reconstructedValid productValid
    reconstructedBound productBound
  unfold verify
  dsimp only
  split
  · change SEABezoutSchoolbookWork.cost skip p value inverse+
      SchoofDivisionWrapperWork.cost p low product 1 1 (by simp)+comparisonCost division.2 [1]+
      SEABezoutSchoolbookWork.cost skip p (kernel low) division.1+addCost p rebuilt [1]+
      comparisonCost reconstructed product+5 ≤ _
    unfold budget addBudget at *
    omega
  · change SEABezoutSchoolbookWork.cost skip p value inverse+
      SchoofDivisionWrapperWork.cost p low product 1 1 (by simp)+comparisonCost division.2 [1]+1 ≤ _
    unfold budget addBudget at *
    omega

theorem accepted_iff (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low value inverse : List Int) :
    (verify skip p low value inverse).accepted=true ↔
      let product := multiplyIntegerLoops p value inverse
      let division := sourceDivisionResult p low product 1 1 (by simp)
      division.2=[1] ∧ sourceIntegerAdd p (multiplyIntegerLoops p (kernel low) division.1) [1]=product := by
  unfold verify
  dsimp only
  split <;> simp_all

theorem accepts_certificate (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low value inverse : List Int) (positive : 0<low.length)
    (certificate : ∃ quotient : (ZMod p)[X],
      fromCoefficients (castCoefficients p value)*fromCoefficients (castCoefficients p inverse)=
        fromCoefficients (castCoefficients p (kernel low))*quotient+1) :
    (verify skip p low value inverse).accepted=true := by
  exact (accepted_iff skip p low value inverse).mpr (SEABezoutSchoolbookWork.external_checks p low value inverse positive certificate)

end Cryptopals.SEABezoutExternalWork
