import CurveQuotientQueryInputPrices

set_option autoImplicit false
set_option Elab.async false

/-! Complete retry split-envelope substitution: recomputed norms/gcds,
factor validation, selected root and both constructor slots. Every branch
is paid, including rejection and work discarded before a recursive child.
The actual existing constructor maximum supplies both host policies. -/
namespace Cryptopals.CurveRetrySplitInputPrices

open SchoofPointRuntime

theorem gcd_mono (bits degree bitsCap degreeCap : Nat) (height : bits ≤ bitsCap) (length : degree ≤ degreeCap) :
    SchoofSplitGcdPrefix.gcdBudget bits degree ≤ SchoofSplitGcdPrefix.gcdBudget bitsCap degreeCap := by
  have divided := CurveQuotientQueryInputPrices.euclid_division_mono bits (degree+1) bitsCap (degreeCap+1) height (by omega)
  have inverse := CurveResiduePolynomialPrices.inverse_mono bits bitsCap height
  have multiplied := CurveResiduePolynomialPrices.multiplication_mono bits (degree+1) bitsCap (degreeCap+1) height (by omega)
  unfold SchoofSplitGcdPrefix.gcdBudget
  gcongr

theorem factor_validation_mono (bits degree bitsCap degreeCap : Nat) (height : bits ≤ bitsCap) (length : degree ≤ degreeCap) :
    SchoofFactorValidationWork.budget bits degree ≤ SchoofFactorValidationWork.budget bitsCap degreeCap := by
  have divided := CurveQuotientQueryInputPrices.euclid_division_mono bits (degree+1) bitsCap (degreeCap+1) height (by omega)
  have multiplied := CurveResiduePolynomialPrices.multiplication_mono bits (degree+1) bitsCap (degreeCap+1) height (by omega)
  have compared := CurveQuotientQueryInputPrices.inverse_comparison_mono bits (degree+1) bitsCap (degreeCap+1) height (by omega)
  unfold SchoofFactorValidationWork.budget
  gcongr

def gcdPrefixPrice (height width : Nat) : Nat :=
  CurveQuotientQueryInputPrices.normPrice height width+SchoofSplitGcdPrefix.gcdBudget height width+
    2*SchoofPolynomialInverseWork.comparisonBudget height (width+1)+12

def coefficientGcdPrice (height width : Nat) : Nat :=
  SchoofSplitGcdPrefix.gcdBudget height width+2*SchoofPolynomialInverseWork.comparisonBudget height (width+1)+16

def selectedRootPrice (height width : Nat) : Nat :=
  SchoofNormInverseWork.budget height width+2*SchoofCanonicalNegationWork.budget height width+
    CurveReductionInputPrices.productPrice height width+SchoofPolynomialInverseWork.comparisonBudget height width+12

def squarePrice (height width : Nat) : Nat :=
  CurveReductionInputPrices.productPrice height width+SchoofPolynomialInverseWork.comparisonBudget height width+10

def signRootPrice (height width : Nat) : Nat := selectedRootPrice height width+squarePrice height width+6

def splitPrice (height width : Nat) : Nat :=
  gcdPrefixPrice height width+coefficientGcdPrice height width+SchoofFactorValidationWork.budget height width+
    signRootPrice height width+2*CurvePreparedInputPrices.constructorPrice height width+26

variable {p height width : Nat} [Fact (Nat.Prime p)]

omit [Fact (Nat.Prime p)] in
theorem gcd_prefix_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofSplitGcdPrefix.budget ctx ≤ gcdPrefixPrice heightCap widthCap := by
  have degree := ctx.degreeBound.trans w
  have norm := CurveQuotientQueryInputPrices.norm_bound height ctx.initial.length width heightCap widthCap h degree w
  have gcd := gcd_mono height ctx.initial.length heightCap widthCap h degree
  have compared := CurveQuotientQueryInputPrices.inverse_comparison_mono height (ctx.initial.length+1) heightCap (widthCap+1) h (by omega)
  unfold SchoofSplitGcdPrefix.budget gcdPrefixPrice
  omega

omit [Fact (Nat.Prime p)] in
theorem coefficient_gcd_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofCoefficientGcdWork.budget ctx ≤ coefficientGcdPrice heightCap widthCap := by
  have degree := ctx.degreeBound.trans w
  have gcd := gcd_mono height ctx.initial.length heightCap widthCap h degree
  have compared := CurveQuotientQueryInputPrices.inverse_comparison_mono height (ctx.initial.length+1) heightCap (widthCap+1) h (by omega)
  unfold SchoofCoefficientGcdWork.budget coefficientGcdPrice
  omega

omit [Fact (Nat.Prime p)] in
theorem selected_root_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofSelectedRootWork.budget ctx ≤ selectedRootPrice heightCap widthCap := by
  have inverse := CurveQuotientQueryInputPrices.norm_inverse_mono height ctx.initial.length heightCap widthCap h (ctx.degreeBound.trans w)
  have negative := CurveQuotientQueryInputPrices.negation_mono height width heightCap widthCap h w
  have multiplied := CurveReductionInputPrices.product_bound height ctx.initial.length width heightCap widthCap h (ctx.degreeBound.trans w) w
  have compared := CurveQuotientQueryInputPrices.inverse_comparison_mono height width heightCap widthCap h w
  unfold SchoofSelectedRootWork.budget selectedRootPrice
  omega

omit [Fact (Nat.Prime p)] in
theorem square_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofSignRootValidation.squareBudget ctx ≤ squarePrice heightCap widthCap := by
  have multiplied := CurveReductionInputPrices.product_bound height ctx.initial.length width heightCap widthCap h (ctx.degreeBound.trans w) w
  have compared := CurveQuotientQueryInputPrices.inverse_comparison_mono height width heightCap widthCap h w
  unfold SchoofSignRootValidation.squareBudget squarePrice
  omega

omit [Fact (Nat.Prime p)] in
theorem sign_root_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofSignRootValidation.budget ctx ≤ signRootPrice heightCap widthCap := by
  have selected := selected_root_bound ctx heightCap widthCap h w
  have squared := square_bound ctx heightCap widthCap h w
  unfold SchoofSignRootValidation.budget signRootPrice
  omega

theorem split_envelope_bound (origin ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofRetryUniformBudget.splitEnvelope origin ctx ≤ splitPrice heightCap widthCap := by
  have prefixWork := gcd_prefix_bound ctx heightCap widthCap h w
  have coefficient := coefficient_gcd_bound ctx heightCap widthCap h w
  have validated := factor_validation_mono height ctx.initial.length heightCap widthCap h (ctx.degreeBound.trans w)
  have sign := sign_root_bound ctx heightCap widthCap h w
  have constructors := CurvePreparedInputPrices.constructor_cap_bound origin heightCap widthCap h w
  unfold SchoofRetryUniformBudget.splitEnvelope splitPrice
  omega

theorem original_split_envelope_bound (csharp : Bool) (field : Nat) [Fact (Nat.Prime field)] (a b : Int) (low : List Int)
    (positive : 0 < low.length) (bounded : SEASeriesReductionWork.Bounded low field.size)
    (degreeCap : Nat) (length : low.length ≤ degreeCap)
    (ctx : Context field (SEAElkiesOriginalImageInputs.height field a b low 1 none) (SEAElkiesOriginalImageInputs.width low none)) :
    SchoofRetryUniformBudget.splitEnvelope (SEAElkiesInitialDomain.context csharp field a b low positive) ctx ≤
      splitPrice (SEAElkiesKernelPriceInputs.parameterHeight field a b) (max 4 (degreeCap+1)) := by
  have raw := SEAElkiesKernelPriceInputs.height_exact field (Fact.out : Nat.Prime field).pos a b low bounded
  exact split_envelope_bound _ ctx _ _ raw.le (CurvePreparedInputPrices.original_width_bound low degreeCap length)

end Cryptopals.CurveRetrySplitInputPrices
