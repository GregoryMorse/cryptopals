import CurvePreparedInputPrices
import SchoofUnitCacheQueryWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete norm/unit-query envelopes for the quotient arithmetic.
Raw modular sums, pair norms, failed polynomial inverses and reference
cache lookup all remain paid. Context degrees come from the proved width
invariant, not an observed successful inverse or a supplied warm cache. -/
namespace Cryptopals.CurveQuotientQueryInputPrices

open SchoofPointRuntime

def sumPrice (height width : Nat) : Nat :=
  SchoofModularSumWork.preparationBudget height width+
    CurveReductionInputPrices.dispatchPrice height (height+1) width width (2*width)+2

theorem sum_bound (bits degree width bitsCap widthCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SchoofModularSumWork.budget bits degree width ≤ sumPrice bitsCap widthCap := by
  have prepare : SchoofModularSumWork.preparationBudget bits width ≤ SchoofModularSumWork.preparationBudget bitsCap widthCap := by
    unfold SchoofModularSumWork.preparationBudget
    gcongr
  have reduced := CurveReductionInputPrices.dispatch_bound bits (bits+1) width degree (2*width)
    bitsCap (bitsCap+1) widthCap widthCap (2*widthCap) height (by omega) length modulus (by omega)
  unfold SchoofModularSumWork.budget sumPrice
  omega

theorem negation_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofCanonicalNegationWork.budget bits width ≤ SchoofCanonicalNegationWork.budget bitsCap widthCap := by
  unfold SchoofCanonicalNegationWork.budget SchoofPolynomialArithmeticWork.negBudget
  gcongr

def normPrice (height width : Nat) : Nat :=
  3*CurveReductionInputPrices.productPrice height width+SchoofCanonicalNegationWork.budget height width+sumPrice height width+14

theorem norm_bound (bits degree width bitsCap widthCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SchoofPairNormWork.budget bits degree width ≤ normPrice bitsCap widthCap := by
  have products := CurveReductionInputPrices.product_bound bits degree width bitsCap widthCap height modulus length
  have negative := negation_mono bits width bitsCap widthCap height length
  have summed := sum_bound bits degree width bitsCap widthCap height modulus length
  unfold SchoofPairNormWork.budget normPrice
  omega

theorem difference_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofPolynomialArithmeticWork.differenceBudget bits width ≤ SchoofPolynomialArithmeticWork.differenceBudget bitsCap widthCap := by
  have multiplied := CurveResiduePolynomialPrices.multiplication_mono bits width bitsCap widthCap height length
  unfold SchoofPolynomialArithmeticWork.differenceBudget SchoofPolynomialArithmeticWork.negBudget SchoofPolynomialArithmeticWork.addBudget
  gcongr

theorem euclid_division_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofPolynomialEuclidWork.divisionBudget bits width ≤ SchoofPolynomialEuclidWork.divisionBudget bitsCap widthCap := by
  have row := CurveResiduePolynomialPrices.per_row_mono bits width bitsCap widthCap height length
  have inverse := CurveResiduePolynomialPrices.inverse_mono bits bitsCap height
  unfold SchoofPolynomialEuclidWork.divisionBudget
  gcongr

theorem euclid_round_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofPolynomialEuclidWork.roundBudget bits width ≤ SchoofPolynomialEuclidWork.roundBudget bitsCap widthCap := by
  have divided := euclid_division_mono bits width bitsCap widthCap height length
  have difference := difference_mono bits width bitsCap widthCap height length
  unfold SchoofPolynomialEuclidWork.roundBudget
  omega

theorem inverse_comparison_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofPolynomialInverseWork.comparisonBudget bits width ≤ SchoofPolynomialInverseWork.comparisonBudget bitsCap widthCap := by
  unfold SchoofPolynomialInverseWork.comparisonBudget
  gcongr

theorem inverse_finish_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofPolynomialInverseWork.finishBudget bits width ≤ SchoofPolynomialInverseWork.finishBudget bitsCap widthCap := by
  have wider : SchoofPolynomialInverseWork.wide width ≤ SchoofPolynomialInverseWork.wide widthCap := by
    unfold SchoofPolynomialInverseWork.wide
    omega
  have inverse := CurveResiduePolynomialPrices.inverse_mono bits bitsCap height
  have multiplied := CurveResiduePolynomialPrices.multiplication_mono bits _ bitsCap _ height wider
  have divided := euclid_division_mono bits _ bitsCap _ height wider
  have summed : SchoofPolynomialArithmeticWork.addBudget bits (SchoofPolynomialInverseWork.wide width) ≤
      SchoofPolynomialArithmeticWork.addBudget bitsCap (SchoofPolynomialInverseWork.wide widthCap) := by
    unfold SchoofPolynomialArithmeticWork.addBudget
    gcongr
  have compared := inverse_comparison_mono bits _ bitsCap _ height wider
  unfold SchoofPolynomialInverseWork.finishBudget
  gcongr

theorem norm_inverse_mono (bits degree bitsCap degreeCap : Nat) (height : bits ≤ bitsCap) (length : degree ≤ degreeCap) :
    SchoofNormInverseWork.budget bits degree ≤ SchoofNormInverseWork.budget bitsCap degreeCap := by
  have divided := euclid_round_mono bits (degree+2) bitsCap (degreeCap+2) height (by omega)
  have finished := inverse_finish_mono bits (degree+2) bitsCap (degreeCap+2) height (by omega)
  unfold SchoofNormInverseWork.budget
  gcongr

theorem equality_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofUnitCacheLookupWork.equalityBudget bits width ≤ SchoofUnitCacheLookupWork.equalityBudget bitsCap widthCap := by
  have compared := inverse_comparison_mono bits width bitsCap widthCap height length
  unfold SchoofUnitCacheLookupWork.equalityBudget
  omega

theorem search_mono (bits width count bitsCap widthCap countCap : Nat)
    (height : bits ≤ bitsCap) (length : width ≤ widthCap) (queries : count ≤ countCap) :
    SchoofUnitCacheLookupWork.searchBudget bits width count ≤ SchoofUnitCacheLookupWork.searchBudget bitsCap widthCap countCap := by
  have compared := equality_mono bits width bitsCap widthCap height length
  unfold SchoofUnitCacheLookupWork.searchBudget
  gcongr

def queryPrice (height width count : Nat) : Nat :=
  SchoofUnitCacheLookupWork.equalityBudget height width+SchoofUnitCacheLookupWork.searchBudget height width count+
    normPrice height width+SchoofNormInverseWork.budget height width+(2*width+4)+8

theorem query_bound (bits degree width count bitsCap widthCap countCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) (queries : count ≤ countCap) :
    SchoofUnitCacheQueryWork.budget bits degree width count ≤ queryPrice bitsCap widthCap countCap := by
  have equal := equality_mono bits width bitsCap widthCap height length
  have searched := search_mono bits width count bitsCap widthCap countCap height length queries
  have norm := norm_bound bits degree width bitsCap widthCap height modulus length
  have inverse := norm_inverse_mono bits degree bitsCap widthCap height modulus
  unfold SchoofUnitCacheQueryWork.budget queryPrice
  omega

variable {p height width : Nat} [Fact (Nat.Prime p)]

omit [Fact (Nat.Prime p)] in
theorem context_query_bound (ctx : Context p height width) (count heightCap widthCap countCap : Nat)
    (h : height ≤ heightCap) (w : width ≤ widthCap) (queries : count ≤ countCap) :
    SchoofPointRuntime.queryBudget ctx count ≤ queryPrice heightCap widthCap countCap :=
  query_bound height ctx.initial.length width count heightCap widthCap countCap h (ctx.degreeBound.trans w) w queries

theorem original_query_bound (csharp : Bool) (field : Nat) [Fact (Nat.Prime field)] (a b : Int) (low : List Int)
    (positive : 0 < low.length) (bounded : SEASeriesReductionWork.Bounded low field.size)
    (degreeCap count countCap : Nat) (length : low.length ≤ degreeCap) (queries : count ≤ countCap) :
    SchoofPointRuntime.queryBudget (SEAElkiesInitialDomain.context csharp field a b low positive) count ≤
      queryPrice (SEAElkiesKernelPriceInputs.parameterHeight field a b) (max 4 (degreeCap+1)) countCap := by
  have raw := SEAElkiesKernelPriceInputs.height_exact field (Fact.out : Nat.Prime field).pos a b low bounded
  exact context_query_bound _ _ _ _ _ raw.le (CurvePreparedInputPrices.original_width_bound low degreeCap length) queries

end Cryptopals.CurveQuotientQueryInputPrices
