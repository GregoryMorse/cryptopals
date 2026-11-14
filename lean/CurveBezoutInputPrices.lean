import CurveKernelScreenInputPrices
import SEABezoutUniformWork

set_option autoImplicit false
set_option Elab.async false

/-! Raw Bezout work at a fixed original field, with all non-field input
dimensions supplied by a priori envelopes. Internal Euclid, both finish
divisions and the independent external reconstruction remain distinct. -/
namespace Cryptopals.CurveBezoutInputPrices

theorem raw_row_mono (p bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SEABezoutRawDivisionLoop.perRowBudget p.size bits width ≤ SEABezoutRawDivisionLoop.perRowBudget p.size bitsCap widthCap := by
  unfold SEABezoutRawDivisionLoop.perRowBudget SEABezoutRawRowWork.updateBudget
  gcongr

theorem raw_division_mono (p bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SEABezoutRawFinishWork.divisionBudget p bits width ≤ SEABezoutRawFinishWork.divisionBudget p bitsCap widthCap := by
  have row := raw_row_mono p bits width bitsCap widthCap height length
  unfold SEABezoutRawFinishWork.divisionBudget
  gcongr

theorem add_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofPolynomialArithmeticWork.addBudget bits width ≤ SchoofPolynomialArithmeticWork.addBudget bitsCap widthCap := by
  unfold SchoofPolynomialArithmeticWork.addBudget
  gcongr

theorem finish_mono (p bits limit bitsCap limitCap : Nat) (height : bits ≤ bitsCap) (length : limit ≤ limitCap) :
    SEABezoutRawFinishWork.budget p bits limit ≤ SEABezoutRawFinishWork.budget p bitsCap limitCap := by
  have wide : SchoofPolynomialInverseWork.wide limit ≤ SchoofPolynomialInverseWork.wide limitCap := by
    unfold SchoofPolynomialInverseWork.wide
    omega
  have canonical := CurveResiduePolynomialPrices.multiplication_mono p.size _ p.size _ (Nat.le_refl _) wide
  have raw := CurveResiduePolynomialPrices.multiplication_mono (p.size+bits+1) _ (p.size+bitsCap+1) _ (by omega) wide
  have divided := raw_division_mono p bits _ bitsCap _ height wide
  have summed := add_mono p.size _ p.size _ (Nat.le_refl _) wide
  have compared := CurveQuotientQueryInputPrices.inverse_comparison_mono p.size _ p.size _ (Nat.le_refl _) wide
  unfold SEABezoutRawFinishWork.budget
  omega

theorem schoolbook_mono (p bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SEABezoutSchoolbookWork.budget p bits width ≤ SEABezoutSchoolbookWork.budget p bitsCap widthCap := by
  have indices := Nat.size_le_size length
  have cells : SchoofCoefficientBitBudget.coefficientBits width width bits bits ≤
      SchoofCoefficientBitBudget.coefficientBits widthCap widthCap bitsCap bitsCap := by
    unfold SchoofCoefficientBitBudget.coefficientBits
    omega
  unfold SEABezoutSchoolbookWork.budget SchoofCoefficientBitBudget.budget
  dsimp only
  gcongr

theorem external_mono (p bits limit bitsCap limitCap : Nat) (height : bits ≤ bitsCap) (length : limit ≤ limitCap) :
    SEABezoutExternalWork.budget p bits limit ≤ SEABezoutExternalWork.budget p bitsCap limitCap := by
  have wide : SchoofPolynomialInverseWork.wide limit ≤ SchoofPolynomialInverseWork.wide limitCap := by
    unfold SchoofPolynomialInverseWork.wide
    omega
  have product := schoolbook_mono p (p.size+bits+1) _ (p.size+bitsCap+1) _ (by omega) wide
  have divided := raw_division_mono p bits _ bitsCap _ height wide
  have summed := add_mono p.size _ p.size _ (Nat.le_refl _) wide
  have compared := CurveQuotientQueryInputPrices.inverse_comparison_mono p.size _ p.size _ (Nat.le_refl _) wide
  unfold SEABezoutExternalWork.budget
  omega

theorem round_mono (p bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SEABezoutRawEuclidWork.roundBudget p.size (p.size+bits+1) width ≤
      SEABezoutRawEuclidWork.roundBudget p.size (p.size+bitsCap+1) widthCap := by
  have divided := CurveResiduePolynomialPrices.gcd_division_mono p.size (p.size+bits+1) width p.size (p.size+bitsCap+1) widthCap
    (Nat.le_refl _) (by omega) length
  have difference := CurveQuotientQueryInputPrices.difference_mono p.size width p.size widthCap (Nat.le_refl _) length
  unfold SEABezoutRawEuclidWork.roundBudget
  omega

theorem inverse_mono (p bits length value bitsCap lengthCap valueCap : Nat)
    (height : bits ≤ bitsCap) (width : length ≤ lengthCap) (valueWidth : value ≤ valueCap) :
    SEABezoutUniformWork.inverseBudget p bits length value ≤ SEABezoutUniformWork.inverseBudget p bitsCap lengthCap valueCap := by
  have limits : SEABezoutUniformWork.limit length value ≤ SEABezoutUniformWork.limit lengthCap valueCap := by
    unfold SEABezoutUniformWork.limit
    exact max_le_max valueWidth (by omega)
  have rounds := round_mono p bits _ bitsCap _ height limits
  have finished := finish_mono p bits _ bitsCap _ height limits
  unfold SEABezoutUniformWork.inverseBudget
  gcongr

theorem attempt_mono (p bits length value bitsCap lengthCap valueCap : Nat)
    (height : bits ≤ bitsCap) (width : length ≤ lengthCap) (valueWidth : value ≤ valueCap) :
    SEABezoutUniformWork.attemptBudget p bits length value ≤ SEABezoutUniformWork.attemptBudget p bitsCap lengthCap valueCap := by
  have limits : SEABezoutUniformWork.limit length value ≤ SEABezoutUniformWork.limit lengthCap valueCap := by
    unfold SEABezoutUniformWork.limit
    exact max_le_max valueWidth (by omega)
  have inverse := inverse_mono p bits length value bitsCap lengthCap valueCap height width valueWidth
  have external := external_mono p bits _ bitsCap _ height limits
  unfold SEABezoutUniformWork.attemptBudget
  omega

theorem budget_mono (p bits length bitsCap lengthCap : Nat) (height : bits ≤ bitsCap) (width : length ≤ lengthCap) :
    SEABezoutUniformWork.budget p bits length ≤ SEABezoutUniformWork.budget p bitsCap lengthCap := by
  have values : max (length-1) 4 ≤ max (lengthCap-1) 4 := max_le_max (by omega) (Nat.le_refl _)
  have attempted := attempt_mono p bits length _ bitsCap lengthCap _ height width values
  unfold SEABezoutUniformWork.budget
  omega

theorem original_bound (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (bounded : SEASeriesReductionWork.Bounded low p.size) (level : Nat) (width : low.length ≤ level) :
    SEABezoutUniformWork.budget p (SEAElkiesOriginalImageInputs.height p a b low 1 none) (SEAKernelGcdRawFinish.kernel low).length ≤
      SEABezoutUniformWork.budget p (SEAElkiesKernelPriceInputs.parameterHeight p a b) (max 4 (level+1)) := by
  have height := SEAElkiesKernelPriceInputs.height_exact p (Fact.out : Nat.Prime p).pos a b low bounded
  apply budget_mono p _ _ _ _ height.le
  unfold SEAKernelGcdRawFinish.kernel
  simp only [List.length_append, List.length_singleton]
  exact (Nat.add_le_add_right width 1).trans (Nat.le_max_right _ _)

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (low : List Int)
    (positive : 0 < low.length) (bounded : SEASeriesReductionWork.Bounded low p.size)
    (level : Nat) (width : low.length ≤ level) :
    (SEABezoutOrderedChecks.prepared csharp p a b low positive).cost ≤
      SEABezoutUniformWork.budget p (SEAElkiesKernelPriceInputs.parameterHeight p a b) (max 4 (level+1)) := by
  have raw := (SEAElkiesOriginalImageInputs.original_modulus_bounded p a b low 1 none).2
  exact (SEABezoutUniformWork.prepared_complete_cost csharp p _ a b low positive raw).trans
    (original_bound p a b low bounded level width)

end Cryptopals.CurveBezoutInputPrices
