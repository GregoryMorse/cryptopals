import SEABezoutRawCertificate
import SEABezoutRawEuclidWork
import SchoofSignedProductWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete post-Euclid work for a positive-degree raw monic modulus.
The two internal divisions and the reconstruction product retain the
original signed coefficient envelope. Their budgets are derived from
array dimensions rather than a successful certificate or supplied trace. -/
namespace Cryptopals.SEABezoutRawFinishWork

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofPolynomialArrayBounds SchoofPolynomialArithmeticWork SchoofPolynomialEuclidWork
open SchoofPolynomialInverseWork

def divisionBudget (p coefficientBits width : Nat) : Nat :=
  width*SEABezoutRawDivisionLoop.perRowBudget p.size coefficientBits width+
    width*((p.size+p.size+1)^2+2+(2*p.size+1)^2+2+4)+EuclidInverseWork.inverseBudget p.size+9

theorem uniform_division_cost (p coefficientBits width : Nat) [Fact (Nat.Prime p)] (low input : List Int)
    (canonical : normalizeFieldArray p input=input)
    (bounded : SEASeriesReductionWork.Bounded (low++[1]) coefficientBits)
    (inputSize : input.length ≤ width) (parentSize : (low++[1]).length ≤ width) :
    SchoofDivisionWrapperWork.cost p low input 1 1 (by simp) ≤ divisionBudget p coefficientBits width := by
  have within : p<2^p.size := Nat.size_le.mp (Nat.le_refl p.size)
  have actual := SEABezoutRawDivisionWork.complete_cost p p.size coefficientBits low input
    (SEAKernelGcdLoopWork.canonical_input_bits p p.size p.size (Fact.out : Nat.Prime p).pos within
      (Nat.le_refl _) input canonical) bounded
  have degree : low.length ≤ width := by simp only [List.length_append,List.length_singleton] at parentSize; omega
  have rows := SEABezoutRawDivisionLoop.per_row_mono p.size coefficientBits low.length width degree
  have count : input.length-low.length ≤ width := by omega
  have rowProduct := Nat.mul_le_mul count rows
  have normalization := Nat.mul_le_mul_right ((p.size+p.size+1)^2+2+(2*p.size+1)^2+2+4) inputSize
  unfold SEABezoutRawDivisionWork.budget at actual
  unfold divisionBudget
  omega

def budget (p coefficientBits limit : Nat) : Nat :=
  EuclidInverseWork.inverseBudget p.size+2*multiplicationBudget p.size (wide limit)+
    multiplicationBudget (p.size+coefficientBits+1) (wide limit)+
    2*divisionBudget p coefficientBits (wide limit)+addBudget p.size (wide limit)+
    2*comparisonBudget p.size (wide limit)+10

theorem complete_cost (skip : Bool) (p coefficientBits limit : Nat) [Fact (Nat.Prime p)]
    (low value finalC : List Int) (gcdLead gcdInverse : Int)
    (parentBounded : SEASeriesReductionWork.Bounded (low++[1]) coefficientBits)
    (valueCanonical : normalizeFieldArray p value=value)
    (coefficientCanonical : normalizeFieldArray p finalC=finalC)
    (parentBound : (low++[1]).length ≤ limit) (valueBound : value.length ≤ limit)
    (coefficientBound : finalC.length ≤ limit) (gcdLeadValid : Cell p gcdLead) (gcdInverseValid : Cell p gcdInverse) :
    (finish skip p low value finalC 1 1 gcdLead gcdInverse (by simp)).cost ≤ budget p coefficientBits limit := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  have within : p<2^p.size := Nat.size_le.mp (Nat.le_refl p.size)
  have heightWithin : p<2^(p.size+coefficientBits+1) :=
    within.trans_le (Nat.pow_le_pow_right (by decide) (by omega))
  let parent := low++[1]
  let scaled := multiplyIntegerLoops p finalC [gcdInverse]
  let result := (sourceDivisionResult p low scaled 1 1 (by simp)).2
  let product := multiplyIntegerLoops p value result
  let division := sourceDivisionResult p low product 1 1 (by simp)
  let rebuiltProduct := multiplyIntegerLoops p division.1 parent
  let reconstructed := sourceIntegerAdd p rebuiltProduct division.2
  have parentSize : parent.length ≤ limit := parentBound
  have valueValid := canonical_cells p positive value valueCanonical
  have coefficientValid := canonical_cells p positive finalC coefficientCanonical
  have scalarValid : Canonical p [gcdInverse] := by
    intro next member
    simpa only [List.mem_singleton.mp member] using gcdInverseValid
  have scaledCanonical := product_canonical p finalC [gcdInverse]
  have scaledBound : scaled.length ≤ limit := (scalar_product_length p finalC gcdInverse).trans coefficientBound
  have resultCanonical := sourceDivisionResult_remainder_canonical p low scaled 1 1 (by simp)
  have resultValid := canonical_cells p positive result resultCanonical
  have resultBound : result.length ≤ limit := by
    have short := (sourceDivisionResult_certificate p low scaled 1 1 (by simp)).2
    change result.length<parent.length at short
    omega
  have productCanonical := product_canonical p value result
  have productValid := canonical_cells p positive product productCanonical
  have productBound : product.length ≤ wide limit := by
    have bound := product_length p value result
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
    change division.2.length<parent.length at short
    unfold wide
    omega
  have rebuiltCanonical := product_canonical p division.1 parent
  have rebuiltValid := canonical_cells p positive rebuiltProduct rebuiltCanonical
  have rebuiltBound : rebuiltProduct.length ≤ wide limit :=
    (quotient_product_length p low product 1 1 (by simp)).trans productBound
  have reconstruction := SchoofPolynomialInverseCertificate.reconstruction_literal p low product 1 1 (by simp) productCanonical
  change reconstructed=product at reconstruction
  have reconstructedValid : Canonical p reconstructed := by rw [reconstruction]; exact productValid
  have reconstructedBound : reconstructed.length ≤ wide limit := by rw [reconstruction]; exact productBound
  have oneValid := canonical_cells p positive [1] (one_canonical p)
  have widen : limit ≤ wide limit := by unfold wide; omega
  have scalarSize : [gcdInverse].length ≤ wide limit := by simp only [List.length_singleton,wide]; omega
  have leadBound : gcdLead.toNat ≤ p := by have small := cell_nat_abs p gcdLead gcdLeadValid; omega
  have inverseCost := EuclidInverseWork.wrapper_cost_bound gcdLead.toNat p p.size positive leadBound within
  have scaleCost := multiplication_cost_bound skip p p.size (wide limit) within finalC [gcdInverse]
    (coefficientBound.trans widen) scalarSize coefficientValid scalarValid
  have reduceCost := uniform_division_cost p coefficientBits (wide limit) low scaled scaledCanonical parentBounded
    (scaledBound.trans widen) (parentBound.trans widen)
  have productCost := multiplication_cost_bound skip p p.size (wide limit) within value result
    (valueBound.trans widen) (resultBound.trans widen) valueValid resultValid
  have certificateCost := uniform_division_cost p coefficientBits (wide limit) low product productCanonical parentBounded
    productBound (parentBound.trans widen)
  have rebuildCost := SchoofSignedProductWork.normalized_cost_bound skip p (p.size+coefficientBits+1) (wide limit)
    heightWithin division.1 parent (SchoofSignedProductWork.canonical_bounded p _ _ heightWithin division.1 quotientValid quotientBound)
    ⟨parentBound.trans widen,fun cell member => (parentBounded cell member).trans (by omega)⟩
  have additionCost := add_cost_bound p p.size positive within rebuiltProduct division.2 rebuiltValid remainderValid
  have additionProduct := Nat.mul_le_mul_right ((2*p.size+1)^2+(2*p.size+2)^2+6)
    (show max rebuiltProduct.length division.2.length ≤ wide limit by omega)
  have firstCheck := comparison_cost_bound p p.size (wide limit) within division.2 [1] remainderValid oneValid remainderBound
    (by simp only [List.length_singleton,wide]; omega)
  have secondCheck := comparison_cost_bound p p.size (wide limit) within reconstructed product reconstructedValid productValid
    reconstructedBound productBound
  change EuclidInverseWork.wrapperCost gcdLead.toNat p+
    SchoofKaratsubaBitBudget.normalizedCost skip p finalC [gcdInverse]+
    SchoofDivisionWrapperWork.cost p low scaled 1 1 (by simp)+
    SchoofKaratsubaBitBudget.normalizedCost skip p value result+
    SchoofDivisionWrapperWork.cost p low product 1 1 (by simp)+
    SchoofKaratsubaBitBudget.normalizedCost skip p division.1 parent+
    addCost p rebuiltProduct division.2+comparisonCost division.2 [1]+comparisonCost reconstructed product+10 ≤ _
  unfold budget addBudget at *
  omega

end Cryptopals.SEABezoutRawFinishWork
