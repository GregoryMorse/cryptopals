import SchoofPolynomialInverseCertificate

set_option autoImplicit false

/-! The source's complete post-Euclid arithmetic: terminal scalar inverse,
coefficient scaling/reduction, product division and both literal guards.
Comparison work projects the complete arrays, conservatively including
tails which a native mismatch could skip. -/
namespace Cryptopals.SchoofPolynomialInverseWork

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofPolynomialArrayBounds SchoofPolynomialArithmeticWork SchoofPolynomialEuclidWork

def comparisonCost (left right : List Int) : Nat :=
  2*((left.map (fun value => SchoofSchoolbookWork.charge value 0)).sum+
    (right.map (fun value => SchoofSchoolbookWork.charge 0 value)).sum)+left.length+right.length+1

def comparisonBudget (bits limit : Nat) : Nat := 2*limit*(2*(bits+1)^2+1)+1

theorem comparison_pair_bound (left right : Int) :
    SchoofSchoolbookWork.charge left right ≤ 2*SchoofSchoolbookWork.charge left 0+2*SchoofSchoolbookWork.charge 0 right := by
  unfold SchoofSchoolbookWork.charge
  simp only [Int.natAbs_zero,Nat.size_zero,Nat.add_zero,Nat.zero_add]
  have bound : ((left.natAbs.size : Int)+(right.natAbs.size : Int)+1)^2 ≤
      2*((left.natAbs.size : Int)+1)^2+2*((right.natAbs.size : Int)+1)^2 := by
    nlinarith [sq_nonneg ((left.natAbs.size : Int)-(right.natAbs.size : Int)),
      Int.natCast_nonneg left.natAbs.size,Int.natCast_nonneg right.natAbs.size]
  exact_mod_cast bound

theorem comparison_cost_bound (p bits limit : Nat) (within : p<2^bits) (left right : List Int)
    (hl : Canonical p left) (hr : Canonical p right) (leftBound : left.length ≤ limit) (rightBound : right.length ≤ limit) :
    comparisonCost left right ≤ comparisonBudget bits limit := by
  have leftCost := SchoofSubtractionRowWork.sum_map_bound left
    (fun value => SchoofSchoolbookWork.charge value 0) ((bits+1)^2) (by
      intro value member
      simpa only [Nat.add_zero] using SchoofSubtractionRowWork.charge_of_sizes value 0 bits 0
        (Nat.size_le.mpr ((cell_nat_abs p value (hl value member)).trans within)) (by decide))
  have rightCost := SchoofSubtractionRowWork.sum_map_bound right
    (fun value => SchoofSchoolbookWork.charge 0 value) ((bits+1)^2) (by
      intro value member
      simpa only [Nat.zero_add] using SchoofSubtractionRowWork.charge_of_sizes 0 value 0 bits (by decide)
        (Nat.size_le.mpr ((cell_nat_abs p value (hr value member)).trans within)))
  have first := Nat.mul_le_mul_right ((bits+1)^2) leftBound
  have second := Nat.mul_le_mul_right ((bits+1)^2) rightBound
  unfold comparisonCost comparisonBudget
  simp only [Nat.mul_add] at *
  nlinarith

theorem scalar_product_length (p : Nat) (values : List Int) (scalar : Int) :
    (multiplyIntegerLoops p values [scalar]).length ≤ values.length := by
  have bound := product_length p values [scalar]
  simp only [List.length_singleton] at bound
  split_ifs at bound <;> omega

theorem quotient_product_length (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) (lead inverse : Int)
    (law : (lead : ZMod p)*(inverse : ZMod p)=1) :
    (multiplyIntegerLoops p (sourceDivisionResult p initial input lead inverse law).1 (initial ++ [lead])).length ≤ input.length := by
  have potential : Potential (input.length+(initial ++ [lead]).length) input (initial ++ [lead]) [] (initial ++ [lead]) := by
    constructor
    · simp only [List.length_nil,Nat.zero_add]; omega
    · omega
  have bound := product_potential p _ input initial [] (initial ++ [lead]) lead inverse law potential
  omega

structure Report where
  candidate : List Int
  product : List Int
  remainder : List Int
  reconstructed : List Int
  cost : Nat

noncomputable def finish (skip : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial value finalC : List Int) (modulusLead modulusInverse gcdLead gcdInverse : Int)
    (modulusLaw : (modulusLead : ZMod p)*(modulusInverse : ZMod p)=1) : Report :=
  let parent := initial ++ [modulusLead]
  let scaled := multiplyIntegerLoops p finalC [gcdInverse]
  let result := (sourceDivisionResult p initial scaled modulusLead modulusInverse modulusLaw).2
  let product := multiplyIntegerLoops p value result
  let division := sourceDivisionResult p initial product modulusLead modulusInverse modulusLaw
  let rebuiltProduct := multiplyIntegerLoops p division.1 parent
  let reconstructed := sourceIntegerAdd p rebuiltProduct division.2
  ⟨result,product,division.2,reconstructed,
    EuclidInverseWork.wrapperCost gcdLead.toNat p+
      SchoofKaratsubaBitBudget.normalizedCost skip p finalC [gcdInverse]+
      SchoofDivisionWrapperWork.cost p initial scaled modulusLead modulusInverse modulusLaw+
      SchoofKaratsubaBitBudget.normalizedCost skip p value result+
      SchoofDivisionWrapperWork.cost p initial product modulusLead modulusInverse modulusLaw+
      SchoofKaratsubaBitBudget.normalizedCost skip p division.1 parent+
      addCost p rebuiltProduct division.2+comparisonCost division.2 [1]+comparisonCost reconstructed product+10⟩

def wide (limit : Nat) : Nat := 2*limit+1

def finishBudget (bits limit : Nat) : Nat :=
  EuclidInverseWork.inverseBudget bits+3*multiplicationBudget bits (wide limit)+
    2*divisionBudget bits (wide limit)+addBudget bits (wide limit)+2*comparisonBudget bits (wide limit)+10

theorem finish_cost_bound (skip : Bool) (p bits limit : Nat) [Fact (Nat.Prime p)] (within : p<2^bits)
    (initial value finalC : List Int) (modulusLead modulusInverse gcdLead gcdInverse : Int)
    (modulusLaw : (modulusLead : ZMod p)*(modulusInverse : ZMod p)=1)
    (parentCanonical : normalizeFieldArray p (initial ++ [modulusLead]) = initial ++ [modulusLead])
    (valueCanonical : normalizeFieldArray p value = value) (coefficientCanonical : normalizeFieldArray p finalC = finalC)
    (parentBound : (initial ++ [modulusLead]).length ≤ limit) (valueBound : value.length ≤ limit) (coefficientBound : finalC.length ≤ limit)
    (gcdLeadValid : Cell p gcdLead) (gcdInverseValid : Cell p gcdInverse) (modulusInverseValid : Cell p modulusInverse) :
    (finish skip p initial value finalC modulusLead modulusInverse gcdLead gcdInverse modulusLaw).cost ≤ finishBudget bits limit := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  let parent := initial ++ [modulusLead]
  let scaled := multiplyIntegerLoops p finalC [gcdInverse]
  let result := (sourceDivisionResult p initial scaled modulusLead modulusInverse modulusLaw).2
  let product := multiplyIntegerLoops p value result
  let division := sourceDivisionResult p initial product modulusLead modulusInverse modulusLaw
  let rebuiltProduct := multiplyIntegerLoops p division.1 parent
  let reconstructed := sourceIntegerAdd p rebuiltProduct division.2
  have parentSize : parent.length ≤ limit := parentBound
  have parentValid := canonical_cells p positive parent parentCanonical
  have valueValid := canonical_cells p positive value valueCanonical
  have coefficientValid := canonical_cells p positive finalC coefficientCanonical
  have scalarValid : Canonical p [gcdInverse] := by intro next member; simpa only [List.mem_singleton.mp member] using gcdInverseValid
  have scaledCanonical := product_canonical p finalC [gcdInverse]
  have scaledValid := canonical_cells p positive scaled scaledCanonical
  have scaledBound : scaled.length ≤ limit := (scalar_product_length p finalC gcdInverse).trans coefficientBound
  have resultCanonical := sourceDivisionResult_remainder_canonical p initial scaled modulusLead modulusInverse modulusLaw
  have resultValid := canonical_cells p positive result resultCanonical
  have resultBound : result.length ≤ limit := by
    have short := (sourceDivisionResult_certificate p initial scaled modulusLead modulusInverse modulusLaw).2
    change result.length < parent.length at short
    omega
  have productCanonical := product_canonical p value result
  have productValid := canonical_cells p positive product productCanonical
  have productBound : product.length ≤ wide limit := by
    have bound := product_length p value result
    change product.length ≤ _ at bound
    split_ifs at bound <;> unfold wide <;> omega
  have quotientCanonical := sourceDivisionResult_quotient_canonical p initial product modulusLead modulusInverse modulusLaw
  have quotientValid := canonical_cells p positive division.1 quotientCanonical
  have quotientBound : division.1.length ≤ wide limit := by
    have bound := quotient_length p initial product modulusLead modulusInverse modulusLaw
    change division.1.length ≤ _ at bound
    omega
  have remainderCanonical := sourceDivisionResult_remainder_canonical p initial product modulusLead modulusInverse modulusLaw
  have remainderValid := canonical_cells p positive division.2 remainderCanonical
  have remainderBound : division.2.length ≤ wide limit := by
    have short := (sourceDivisionResult_certificate p initial product modulusLead modulusInverse modulusLaw).2
    change division.2.length < parent.length at short
    unfold wide
    omega
  have rebuiltCanonical := product_canonical p division.1 parent
  have rebuiltValid := canonical_cells p positive rebuiltProduct rebuiltCanonical
  have rebuiltBound : rebuiltProduct.length ≤ wide limit :=
    (quotient_product_length p initial product modulusLead modulusInverse modulusLaw).trans productBound
  have reconstruction := SchoofPolynomialInverseCertificate.reconstruction_literal p initial product modulusLead modulusInverse modulusLaw productCanonical
  change reconstructed = product at reconstruction
  have reconstructedValid : Canonical p reconstructed := by rw [reconstruction]; exact productValid
  have reconstructedBound : reconstructed.length ≤ wide limit := by rw [reconstruction]; exact productBound
  have oneValid := canonical_cells p positive [1] (one_canonical p)
  have widen : limit ≤ wide limit := by unfold wide; omega
  have scalarSize : [gcdInverse].length ≤ wide limit := by simp only [List.length_singleton,wide]; omega
  have leadBound : gcdLead.toNat ≤ p := by have small := cell_nat_abs p gcdLead gcdLeadValid; omega
  have inverseCost := EuclidInverseWork.wrapper_cost_bound gcdLead.toNat p bits positive leadBound within
  have scaleCost := multiplication_cost_bound skip p bits (wide limit) within finalC [gcdInverse]
    (coefficientBound.trans widen) scalarSize coefficientValid scalarValid
  have reduceCost := division_cost_uniform p bits (wide limit) within initial scaled modulusLead modulusInverse modulusLaw
    scaledValid parentValid modulusInverseValid (scaledBound.trans widen) (parentBound.trans widen)
  have productCost := multiplication_cost_bound skip p bits (wide limit) within value result
    (valueBound.trans widen) (resultBound.trans widen) valueValid resultValid
  have certificateCost := division_cost_uniform p bits (wide limit) within initial product modulusLead modulusInverse modulusLaw
    productValid parentValid modulusInverseValid productBound (parentBound.trans widen)
  have rebuildCost := multiplication_cost_bound skip p bits (wide limit) within division.1 parent quotientBound (parentBound.trans widen) quotientValid parentValid
  have additionCost := add_cost_bound p bits positive within rebuiltProduct division.2 rebuiltValid remainderValid
  have additionProduct := Nat.mul_le_mul_right ((2*bits+1)^2+(2*bits+2)^2+6)
    (show max rebuiltProduct.length division.2.length ≤ wide limit by omega)
  have firstCheck := comparison_cost_bound p bits (wide limit) within division.2 [1] remainderValid oneValid remainderBound
    (by simp only [List.length_singleton,wide]; omega)
  have secondCheck := comparison_cost_bound p bits (wide limit) within reconstructed product reconstructedValid productValid reconstructedBound productBound
  change EuclidInverseWork.wrapperCost gcdLead.toNat p+
    SchoofKaratsubaBitBudget.normalizedCost skip p finalC [gcdInverse]+
    SchoofDivisionWrapperWork.cost p initial scaled modulusLead modulusInverse modulusLaw+
    SchoofKaratsubaBitBudget.normalizedCost skip p value result+
    SchoofDivisionWrapperWork.cost p initial product modulusLead modulusInverse modulusLaw+
    SchoofKaratsubaBitBudget.normalizedCost skip p division.1 parent+
    addCost p rebuiltProduct division.2+comparisonCost division.2 [1]+comparisonCost reconstructed product+10 ≤ _
  unfold finishBudget addBudget at *
  omega

theorem finish_checks (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value finalC : List Int)
    (modulusLead modulusInverse gcdLead gcdInverse : Int)
    (modulusLaw : (modulusLead : ZMod p)*(modulusInverse : ZMod p)=1)
    (gcdLaw : (gcdLead : ZMod p)*(gcdInverse : ZMod p)=1) (positive : 0 < initial.length)
    (canonical : normalizeFieldArray p (initial ++ [modulusLead]) = initial ++ [modulusLead])
    (invariant : fromCoefficients (castCoefficients p (initial ++ [modulusLead])) ∣
      fromCoefficients (castCoefficients p [gcdLead])-
        fromCoefficients (castCoefficients p finalC)*fromCoefficients (castCoefficients p value)) :
    let report := finish skip p initial value finalC modulusLead modulusInverse gcdLead gcdInverse modulusLaw
    report.remainder=[1] ∧ report.reconstructed=report.product := by
  have certificate := SchoofPolynomialInverseCertificate.scaled_inverse_certificate p initial value finalC
    modulusLead modulusInverse gcdLead gcdInverse modulusLaw gcdLaw invariant
  constructor
  · exact SchoofPolynomialInverseCertificate.remainder_one p initial value _ modulusLead modulusInverse modulusLaw positive canonical certificate
  · exact SchoofPolynomialInverseCertificate.reconstruction_literal p initial _ modulusLead modulusInverse modulusLaw (product_canonical p value _)

end Cryptopals.SchoofPolynomialInverseWork
