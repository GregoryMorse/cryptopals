import CurveQuotientQueryInputPrices
import SEAElkiesRetainedImageWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete scalar/pair binary powers and the source's Frobenius image
policies. Python's prepared reads and C#'s repeated X/Y getters are paid
separately; the seed and image are not silently merged. The actual
retained-image caller supplies every degree/height/exponent envelope. -/
namespace Cryptopals.CurveFrobeniusInputPrices

open SchoofPointRuntime

def pairProductPrice (height width : Nat) : Nat :=
  5*CurveReductionInputPrices.productPrice height width+2*CurveQuotientQueryInputPrices.sumPrice height width+12

theorem pair_product_bound (bits degree width bitsCap widthCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SchoofPairProductWork.unitBudget bits degree width ≤ pairProductPrice bitsCap widthCap := by
  have multiplied := CurveReductionInputPrices.product_bound bits degree width bitsCap widthCap height modulus length
  have summed := CurveQuotientQueryInputPrices.sum_bound bits degree width bitsCap widthCap height modulus length
  unfold SchoofPairProductWork.unitBudget pairProductPrice
  omega

def scalarPowerPrice (height width exponent : Nat) : Nat :=
  exponent*(2*CurveReductionInputPrices.productPrice height width+SchoofBinaryPowerWork.bitBudget exponent)+(exponent+1)^2+3

theorem scalar_power_bound (bits degree width exponent bitsCap widthCap exponentCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) (e : exponent ≤ exponentCap) :
    SchoofCachedPowerWork.budget bits degree width exponent ≤ scalarPowerPrice bitsCap widthCap exponentCap := by
  have multiplied := CurveReductionInputPrices.product_bound bits degree width bitsCap widthCap height modulus length
  have control := CurveResiduePolynomialPrices.binary_control_mono exponent exponentCap e
  unfold SchoofCachedPowerWork.budget scalarPowerPrice
  gcongr

def pairPowerPrice (height width exponent : Nat) : Nat :=
  exponent*(2*pairProductPrice height width+SchoofBinaryPowerWork.bitBudget exponent)+(exponent+1)^2+3

theorem pair_power_bound (bits degree width exponent bitsCap widthCap exponentCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) (e : exponent ≤ exponentCap) :
    SchoofPairPowerWork.budget bits degree width exponent ≤ pairPowerPrice bitsCap widthCap exponentCap := by
  have multiplied := pair_product_bound bits degree width bitsCap widthCap height modulus length
  have control := CurveResiduePolynomialPrices.binary_control_mono exponent exponentCap e
  unfold SchoofPairPowerWork.budget pairPowerPrice
  gcongr

def projectionPrice (height width : Nat) : Nat :=
  3*CurveReductionInputPrices.reductionPrice height width+CurveReductionInputPrices.productPrice height width+
    CurveQuotientQueryInputPrices.sumPrice height width+6

theorem projection_bound (bits degree width bitsCap widthCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SchoofProjectionWork.budget bits degree width ≤ projectionPrice bitsCap widthCap := by
  have reduced := CurveReductionInputPrices.reduction_bound bits degree width bitsCap widthCap height modulus length
  have multiplied := CurveReductionInputPrices.product_bound bits degree width bitsCap widthCap height modulus length
  have summed := CurveQuotientQueryInputPrices.sum_bound bits degree width bitsCap widthCap height modulus length
  unfold SchoofProjectionWork.budget projectionPrice
  omega

def csharpImagePrice (height width exponent : Nat) : Nat :=
  2*CurveReductionInputPrices.reductionPrice height width+2*pairPowerPrice height width exponent+12

theorem csharp_image_bound (bits degree width exponent bitsCap widthCap exponentCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) (e : exponent ≤ exponentCap) :
    SEAElkiesCSharpImageWork.budget bits degree width exponent ≤ csharpImagePrice bitsCap widthCap exponentCap := by
  have reduced := CurveReductionInputPrices.reduction_bound bits degree width bitsCap widthCap height modulus length
  have powered := pair_power_bound bits degree width exponent bitsCap widthCap exponentCap height modulus length e
  unfold SEAElkiesCSharpImageWork.budget SEAElkiesOrdinateRead.budget csharpImagePrice
  omega

theorem scalar_control_mono (exponent cap : Nat) (within : exponent ≤ cap) :
    SEAElkiesPythonImageWork.scalarBudget exponent ≤ SEAElkiesPythonImageWork.scalarBudget cap := by
  unfold SEAElkiesPythonImageWork.scalarBudget
  gcongr

def pythonImagePrice (height width exponent : Nat) : Nat :=
  2*scalarPowerPrice height width exponent+projectionPrice height width+SEAElkiesPythonImageWork.scalarBudget exponent+6

theorem python_image_bound (bits degree width exponent bitsCap widthCap exponentCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) (e : exponent ≤ exponentCap) :
    SEAElkiesPythonImageWork.budget bits degree width exponent ≤ pythonImagePrice bitsCap widthCap exponentCap := by
  have powered := scalar_power_bound bits degree width exponent bitsCap widthCap exponentCap height modulus length e
  have projected := projection_bound bits degree width bitsCap widthCap height modulus length
  have control := scalar_control_mono exponent exponentCap e
  unfold SEAElkiesPythonImageWork.budget pythonImagePrice
  omega

def imagePrice (height width exponent : Nat) : Nat := max (csharpImagePrice height width exponent) (pythonImagePrice height width exponent)

theorem image_bound (host : Bool) (bits degree width exponent bitsCap widthCap exponentCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) (e : exponent ≤ exponentCap) :
    SEAElkiesSeedImageWork.imageBudget host bits degree width exponent ≤ imagePrice bitsCap widthCap exponentCap := by
  have csharp := csharp_image_bound bits degree width exponent bitsCap widthCap exponentCap height modulus length e
  have python := python_image_bound bits degree width exponent bitsCap widthCap exponentCap height modulus length e
  unfold SEAElkiesSeedImageWork.imageBudget imagePrice
  cases host
  · exact python.trans (Nat.le_max_right _ _)
  · exact csharp.trans (Nat.le_max_left _ _)

def seedPrice (height width : Nat) : Nat := 2*CurveReductionInputPrices.reductionPrice height width+14

theorem seed_bound (bits degree width bitsCap widthCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SEAElkiesSeedImageWork.seedBudget bits degree width ≤ seedPrice bitsCap widthCap := by
  have reduced := CurveReductionInputPrices.reduction_bound bits degree width bitsCap widthCap height modulus length
  unfold SEAElkiesSeedImageWork.seedBudget SEAElkiesOrdinateRead.budget seedPrice
  omega

def seedImagePrice (height width exponent : Nat) : Nat := seedPrice height width+imagePrice height width exponent+4

theorem seed_image_bound (host : Bool) (bits degree width exponent bitsCap widthCap exponentCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) (e : exponent ≤ exponentCap) :
    SEAElkiesSeedImageWork.budget host bits degree width exponent ≤ seedImagePrice bitsCap widthCap exponentCap := by
  have seed := seed_bound bits degree width bitsCap widthCap height modulus length
  have image := image_bound host bits degree width exponent bitsCap widthCap exponentCap height modulus length e
  unfold SEAElkiesSeedImageWork.budget seedImagePrice
  omega

variable {p height width : Nat} [Fact (Nat.Prime p)]

omit [Fact (Nat.Prime p)] in
theorem retained_image_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SEAElkiesRetainedImageWork.budget ctx ≤ seedImagePrice heightCap widthCap heightCap :=
  seed_image_bound ctx.csharp height ctx.initial.length width height heightCap widthCap heightCap h (ctx.degreeBound.trans w) w h

theorem original_retained_image_bound (csharp : Bool) (field : Nat) [Fact (Nat.Prime field)] (a b : Int) (low : List Int)
    (positive : 0 < low.length) (bounded : SEASeriesReductionWork.Bounded low field.size) (degreeCap : Nat) (length : low.length ≤ degreeCap) :
    SEAElkiesRetainedImageWork.budget (SEAElkiesInitialDomain.context csharp field a b low positive) ≤
      seedImagePrice (SEAElkiesKernelPriceInputs.parameterHeight field a b) (max 4 (degreeCap+1)) (SEAElkiesKernelPriceInputs.parameterHeight field a b) := by
  have raw := SEAElkiesKernelPriceInputs.height_exact field (Fact.out : Nat.Prime field).pos a b low bounded
  exact retained_image_bound _ _ _ raw.le (CurvePreparedInputPrices.original_width_bound low degreeCap length)

end Cryptopals.CurveFrobeniusInputPrices
