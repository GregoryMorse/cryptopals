import CurveResiduePolynomialPrices
import SchoofPreparationPrimitivesWork

set_option autoImplicit false
set_option Elab.async false

/-! Uniform original-input reduction prices across the degree-96 switch.
No monotonicity across the dispatch guard or count-minus-degree iteration
bound is assumed: the complete fast and long-division envelopes are paid
separately, with actual count/degree/cache capacities supplied explicitly. -/
namespace Cryptopals.CurveReductionInputPrices

theorem convolution_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofPolynomialArithmeticWork.convolutionBits bits width ≤ SchoofPolynomialArithmeticWork.convolutionBits bitsCap widthCap := by
  have indices := Nat.size_le_size length
  unfold SchoofPolynomialArithmeticWork.convolutionBits
  omega

theorem newton_step_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofNewtonStepWork.stepBudget bits width ≤ SchoofNewtonStepWork.stepBudget bitsCap widthCap := by
  have convolution := convolution_mono bits width bitsCap widthCap height length
  have multiplied := CurveResiduePolynomialPrices.multiplication_mono bits width bitsCap widthCap height length
  unfold SchoofNewtonStepWork.stepBudget SchoofNewtonStepWork.correctionUnit SchoofNewtonStepWork.retainUnit
  gcongr

theorem fast_prepare_mono (bits input count bitsCap inputCap countCap : Nat)
    (height : bits ≤ bitsCap) (raw : input ≤ inputCap) (length : count ≤ countCap) :
    SchoofFastReducerWork.preparationBudget bits input count ≤ SchoofFastReducerWork.preparationBudget bitsCap inputCap countCap := by
  unfold SchoofFastReducerWork.preparationBudget
  gcongr

theorem fast_short_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofFastReducerWork.shortBudget bits width ≤ SchoofFastReducerWork.shortBudget bitsCap widthCap := by
  unfold SchoofFastReducerWork.shortBudget
  gcongr

theorem fast_long_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofFastReducerWork.longBudget bits width ≤ SchoofFastReducerWork.longBudget bitsCap widthCap := by
  have indices := Nat.size_le_size length
  have convolution := convolution_mono bits width bitsCap widthCap height length
  have multiplied := CurveResiduePolynomialPrices.multiplication_mono bits width bitsCap widthCap height length
  have step := newton_step_mono bits width bitsCap widthCap height length
  unfold SchoofFastReducerWork.longBudget SchoofNewtonStepWork.retainUnit SchoofFastCellWork.cellBudget SchoofFastCellWork.finishBudget
  dsimp only
  gcongr

theorem fast_mono (bits input count limit bitsCap inputCap countCap limitCap : Nat)
    (height : bits ≤ bitsCap) (raw : input ≤ inputCap) (length : count ≤ countCap) (cache : limit ≤ limitCap) :
    SchoofFastReducerWork.budget bits input count limit ≤ SchoofFastReducerWork.budget bitsCap inputCap countCap limitCap := by
  have prepared := fast_prepare_mono bits input count bitsCap inputCap countCap height raw length
  have short := fast_short_mono bits limit bitsCap limitCap height cache
  have long := fast_long_mono bits limit bitsCap limitCap height cache
  unfold SchoofFastReducerWork.budget
  gcongr

def longPrice (bits input count degree : Nat) : Nat :=
  count*((input+bits+1)^2+2)+count*(degree*SchoofSubtractionRowWork.updateBudget bits+4)+
    count+degree*((2*bits+1)^2+3)+5

theorem long_bound (bits input count degree bitsCap inputCap countCap degreeCap : Nat)
    (height : bits ≤ bitsCap) (raw : input ≤ inputCap) (length : count ≤ countCap) (modulus : degree ≤ degreeCap) :
    SchoofReductionWrapperWork.budget bits input count degree ≤ longPrice bitsCap inputCap countCap degreeCap := by
  have iterations : count-degree ≤ countCap := (Nat.sub_le count degree).trans length
  unfold SchoofReductionWrapperWork.budget longPrice SchoofSubtractionRowWork.updateBudget
  gcongr

def dispatchPrice (bits input count degree limit : Nat) : Nat :=
  SchoofFastReducerWork.budget bits input count limit+longPrice bits input count degree+count+degree+5

theorem dispatch_bound (bits input count degree limit bitsCap inputCap countCap degreeCap limitCap : Nat)
    (height : bits ≤ bitsCap) (raw : input ≤ inputCap) (length : count ≤ countCap)
    (modulus : degree ≤ degreeCap) (cache : limit ≤ limitCap) :
    SchoofReductionDispatchWork.budget bits input count degree limit ≤ dispatchPrice bitsCap inputCap countCap degreeCap limitCap := by
  have fast := fast_mono bits input count limit bitsCap inputCap countCap limitCap height raw length cache
  have long := long_bound bits input count degree bitsCap inputCap countCap degreeCap height raw length modulus
  unfold SchoofReductionDispatchWork.budget dispatchPrice
  split_ifs <;> omega

def reductionPrice (bits width : Nat) : Nat := dispatchPrice bits bits width width (2*width)+width+2

theorem reduction_bound (bits degree width bitsCap widthCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SchoofPreparationPrimitivesWork.reductionBudget bits degree width ≤ reductionPrice bitsCap widthCap := by
  have reduced := dispatch_bound bits bits width degree (2*width) bitsCap bitsCap widthCap widthCap (2*widthCap)
    height height length modulus (by omega)
  unfold SchoofPreparationPrimitivesWork.reductionBudget reductionPrice
  omega

def missPrice (bits width : Nat) : Nat := reductionPrice bits width+1

theorem miss_bound (bits degree width bitsCap widthCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SchoofCubicCacheWork.missBudget bits degree width ≤ missPrice bitsCap widthCap := by
  have reduced := reduction_bound bits degree width bitsCap widthCap height modulus length
  change SchoofPreparationPrimitivesWork.reductionBudget bits degree width+1 ≤ reductionPrice bitsCap widthCap+1
  omega

def productPrice (bits width : Nat) : Nat :=
  SchoofPolynomialArithmeticWork.multiplicationBudget bits width+
    dispatchPrice bits (SchoofPolynomialArithmeticWork.convolutionBits bits width) (2*width) width (2*width)+2

theorem product_bound (bits degree width bitsCap widthCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SchoofModularProductWork.budget bits degree width ≤ productPrice bitsCap widthCap := by
  have multiplied := CurveResiduePolynomialPrices.multiplication_mono bits width bitsCap widthCap height length
  have convolution := convolution_mono bits width bitsCap widthCap height length
  have reduced := dispatch_bound bits (SchoofPolynomialArithmeticWork.convolutionBits bits width) (2*width) degree (2*width)
    bitsCap (SchoofPolynomialArithmeticWork.convolutionBits bitsCap widthCap) (2*widthCap) widthCap (2*widthCap)
    height convolution (by omega) modulus (by omega)
  unfold SchoofModularProductWork.budget productPrice
  omega

end Cryptopals.CurveReductionInputPrices
