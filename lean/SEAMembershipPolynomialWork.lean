import SEABezoutSchoolbookWork
import SEABezoutRawFinishWork
import SchoofDivisionPrimitiveWork
import SEAElkiesProductFactorCertificate

set_option autoImplicit false
set_option Elab.async false

/-! Division plus the separately executed schoolbook factor check against
a raw monic kernel. The final normalization/comparison is reached only
after an empty remainder. Canonical fresh division polynomials still pay
the normalization explicitly executed by each host. -/
namespace Cryptopals.SEAMembershipPolynomialWork

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofPolynomialArrayBounds SchoofPolynomialInverseWork SEAKernelGcdRawFinish

structure Report where
  accepted : Bool
  cost : Nat

def emptyCost (values : List Int) : Nat := SchoofCrtStepWork.charge (values.length : Nat) 0+2
def emptyBudget (width : Nat) : Nat := (width.size+1)^2+2

theorem empty_cost_bound (values : List Int) (width : Nat) (bounded : values.length ≤ width) :
    emptyCost values ≤ emptyBudget width := by
  have sizes := Nat.size_le_size bounded
  unfold emptyCost emptyBudget SchoofCrtStepWork.charge
  simp only [Int.natAbs_natCast,Int.natAbs_zero,Nat.size_zero,Nat.add_zero]
  exact Nat.add_le_add_right (Nat.pow_le_pow_left (Nat.add_le_add_right sizes 1) 2) 2

noncomputable def verify (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low polynomial : List Int) : Report :=
  let division := sourceDivisionResult p low polynomial 1 1 (by simp)
  let before := SchoofDivisionWrapperWork.cost p low polynomial 1 1 (by simp)+emptyCost division.2
  if division.2=[] then
    let product := multiplyIntegerLoops p division.1 (kernel low)
    let normalized := normalizeFieldArray p polynomial
    ⟨decide (product=normalized),before+SEABezoutSchoolbookWork.cost skip p division.1 (kernel low)+
      SchoofDivisionPrimitiveWork.normalizeCost p polynomial+comparisonCost product normalized+5⟩
  else ⟨false,before+1⟩

def budget (p coefficientBits width : Nat) : Nat :=
  SEABezoutRawFinishWork.divisionBudget p coefficientBits width+emptyBudget width+
    SEABezoutSchoolbookWork.budget p (p.size+coefficientBits+1) width+
    SchoofDivisionPrimitiveWork.normalizeBudget p.size p.size width+comparisonBudget p.size width+5

theorem complete_cost (skip : Bool) (p coefficientBits width : Nat) [Fact (Nat.Prime p)]
    (low polynomial : List Int) (parentSize : (kernel low).length ≤ width) (inputSize : polynomial.length ≤ width)
    (rawBound : SEASeriesReductionWork.Bounded (kernel low) coefficientBits)
    (canonical : normalizeFieldArray p polynomial=polynomial) :
    (verify skip p low polynomial).cost ≤ budget p coefficientBits width := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  have within : p<2^p.size := Nat.size_le.mp (Nat.le_refl p.size)
  have heightWithin : p<2^(p.size+coefficientBits+1) :=
    within.trans_le (Nat.pow_le_pow_right (by decide) (by omega))
  let division := sourceDivisionResult p low polynomial 1 1 (by simp)
  let product := multiplyIntegerLoops p division.1 (kernel low)
  let normalized := normalizeFieldArray p polynomial
  have inputValid := canonical_cells p positive polynomial canonical
  have quotientCanonical := sourceDivisionResult_quotient_canonical p low polynomial 1 1 (by simp)
  have quotientValid := canonical_cells p positive division.1 quotientCanonical
  have quotientBound : division.1.length ≤ width := by
    have bound := quotient_length p low polynomial 1 1 (by simp)
    change division.1.length ≤ _ at bound
    omega
  have remainderBound : division.2.length ≤ width := by
    have short := (sourceDivisionResult_certificate p low polynomial 1 1 (by simp)).2
    change division.2.length<(kernel low).length at short
    omega
  have productCanonical := product_canonical p division.1 (kernel low)
  have productValid := canonical_cells p positive product productCanonical
  have productBound : product.length ≤ width :=
    (quotient_product_length p low polynomial 1 1 (by simp)).trans inputSize
  have normalizedValid := normalized_canonical p positive polynomial
  have normalizedBound : normalized.length ≤ width := (normalizeFieldArray_length_le p polynomial).trans inputSize
  have divideCost := SEABezoutRawFinishWork.uniform_division_cost p coefficientBits width low polynomial canonical rawBound inputSize parentSize
  have emptyCheck := empty_cost_bound division.2 width remainderBound
  have schoolbook := SEABezoutSchoolbookWork.complete_cost skip p (p.size+coefficientBits+1) width division.1 (kernel low)
    (SchoofSignedProductWork.canonical_bounded p _ _ heightWithin division.1 quotientValid quotientBound)
    ⟨parentSize,fun value member => (rawBound value member).trans (by omega)⟩
  have normalization := SchoofDivisionPrimitiveWork.normalize_cost_bound p p.size p.size width within polynomial
    (SchoofSignedProductWork.canonical_bounded p _ _ within polynomial inputValid inputSize)
  have comparison := comparison_cost_bound p p.size width within product normalized productValid normalizedValid productBound normalizedBound
  unfold verify
  dsimp only
  split
  · change SchoofDivisionWrapperWork.cost p low polynomial 1 1 (by simp)+emptyCost division.2+
      SEABezoutSchoolbookWork.cost skip p division.1 (kernel low)+SchoofDivisionPrimitiveWork.normalizeCost p polynomial+
      comparisonCost product normalized+5 ≤ _
    unfold budget
    omega
  · change SchoofDivisionWrapperWork.cost p low polynomial 1 1 (by simp)+emptyCost division.2+1 ≤ _
    unfold budget
    omega

theorem accepted_iff_literal (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low polynomial : List Int) :
    (verify skip p low polynomial).accepted=true ↔
      let division := sourceDivisionResult p low polynomial 1 1 (by simp)
      division.2=[] ∧ multiplyIntegerLoops p division.1 (kernel low)=normalizeFieldArray p polynomial := by
  unfold verify
  dsimp only
  split <;> simp_all

theorem accepted_iff_factor (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low polynomial : List Int) :
    (verify skip p low polynomial).accepted=true ↔
      fromCoefficients (castCoefficients p (kernel low)) ∣ fromCoefficients (castCoefficients p polynomial) := by
  rw [accepted_iff_literal]
  dsimp only
  constructor
  · rintro ⟨empty,reconstructed⟩
    apply SEAElkiesProductFactorCertificate.exact_product_certifies_factor p (kernel low) _ polynomial
    rw [normalizeFieldArray_multiplyIntegerLoops]
    exact reconstructed
  · intro divides
    refine ⟨sourceDivisionResult_remainder_nil_of_dvd p low polynomial 1 1 (by simp) divides,?_⟩
    have reconstructed := SEAElkiesProductFactorCertificate.source_factor_reconstructs_of_dvd p low polynomial divides
    rw [normalizeFieldArray_multiplyIntegerLoops] at reconstructed
    exact reconstructed

theorem failed_remainder_prefix (skip : Bool) (p : Nat) [Fact (Nat.Prime p)] (low polynomial : List Int)
    (nonempty : (sourceDivisionResult p low polynomial 1 1 (by simp)).2≠[]) :
    (verify skip p low polynomial).accepted=false ∧
      (verify skip p low polynomial).cost=SchoofDivisionWrapperWork.cost p low polynomial 1 1 (by simp)+
        emptyCost (sourceDivisionResult p low polynomial 1 1 (by simp)).2+1 := by
  simp [verify,nonempty]

theorem host_value_agreement (p : Nat) [Fact (Nat.Prime p)] (low polynomial : List Int) :
    (verify false p low polynomial).accepted=(verify true p low polynomial).accepted := by
  apply Bool.eq_iff_iff.mpr
  rw [accepted_iff_factor,accepted_iff_factor]

end Cryptopals.SEAMembershipPolynomialWork
