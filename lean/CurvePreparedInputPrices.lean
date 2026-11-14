import CurveReductionInputPrices
import SchoofRetryUniformBudget
import SEAElkiesInitialDomain
import SEAElkiesKernelPriceInputs

set_option autoImplicit false
set_option Elab.async false

/-! Original-size prepared-context and retry-constructor envelopes. The
source's eager/lazy policies and degree-96 reduction branches are both
covered. Existing shape maxima are bounded by their actual templates;
no new maximum over complete executions or supplied callback is used. -/
namespace Cryptopals.CurvePreparedInputPrices

open SchoofPointRuntime

def modulusPrice (height width : Nat) : Nat :=
  SchoofModulusConstructionWork.inverseBudget height+
    SchoofPolynomialArithmeticWork.multiplicationBudget height width+
    SchoofModulusConstructionWork.mapBudget height width+width+6

theorem modulus_bound (host : Bool) (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofModulusConstructionWork.budget host bits width ≤ modulusPrice bitsCap widthCap := by
  have inverse : SchoofModulusConstructionWork.inverseBudget bits ≤ SchoofModulusConstructionWork.inverseBudget bitsCap := by
    have euclid := CurveResiduePolynomialPrices.inverse_mono bits bitsCap height
    unfold SchoofModulusConstructionWork.inverseBudget
    gcongr
  have multiplied := CurveResiduePolynomialPrices.multiplication_mono bits width bitsCap widthCap height length
  have mapped : SchoofModulusConstructionWork.mapBudget bits width ≤ SchoofModulusConstructionWork.mapBudget bitsCap widthCap := by
    unfold SchoofModulusConstructionWork.mapBudget
    gcongr
  unfold SchoofModulusConstructionWork.budget modulusPrice
  cases host <;> simp only [Bool.false_eq_true,ite_false,ite_true] <;> omega

theorem comparison_mono (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofPreparedInitializationWork.comparisonBudget bits width ≤ SchoofPreparedInitializationWork.comparisonBudget bitsCap widthCap := by
  unfold SchoofPreparedInitializationWork.comparisonBudget
  gcongr

def initialPrice (height width : Nat) : Nat :=
  3*CurveReductionInputPrices.reductionPrice height width+CurveReductionInputPrices.missPrice height width+
    CurveReductionInputPrices.productPrice height width+SchoofPreparedInitializationWork.comparisonBudget height width+34

theorem initial_policy_bound (host : Bool) (bits degree width bitsCap widthCap : Nat)
    (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SchoofPreparedInitializationWork.budget host bits degree width+
      (if host then SchoofCubicCacheWork.missBudget bits degree width else 0) ≤ initialPrice bitsCap widthCap := by
  have reduced := CurveReductionInputPrices.reduction_bound bits degree width bitsCap widthCap height modulus length
  have miss := CurveReductionInputPrices.miss_bound bits degree width bitsCap widthCap height modulus length
  have multiplied := CurveReductionInputPrices.product_bound bits degree width bitsCap widthCap height modulus length
  have compared := comparison_mono bits width bitsCap widthCap height length
  unfold SchoofPreparedInitializationWork.budget initialPrice
  cases host <;> simp only [Bool.false_eq_true,ite_false,ite_true] <;> omega

variable {p height width : Nat} [Fact (Nat.Prime p)]

omit [Fact (Nat.Prime p)] in
theorem initial_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofPreparedStartContracts.initialBudget ctx ≤ initialPrice heightCap widthCap :=
  initial_policy_bound ctx.csharp height ctx.initial.length width heightCap widthCap h (ctx.degreeBound.trans w) w

def constructorPrice (height width : Nat) : Nat := modulusPrice height width+initialPrice height width+8

omit [Fact (Nat.Prime p)] in
theorem constructor_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofRetryUniformBudget.constructorPrice ctx ≤ constructorPrice heightCap widthCap := by
  have modulus := modulus_bound ctx.csharp height width heightCap widthCap h w
  have initial := initial_bound ctx heightCap widthCap h w
  unfold SchoofRetryUniformBudget.constructorPrice constructorPrice
  omega

theorem constructor_cap_bound (origin : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofRetryUniformBudget.constructorCap origin ≤ constructorPrice heightCap widthCap := by
  apply SchoofFiniteBudgetCap.cap_le origin SchoofRetryUniformBudget.constructorPrice
  intro host degree _
  exact constructor_bound (SchoofFiniteBudgetCap.template origin host degree) heightCap widthCap h w

theorem original_width_bound (low : List Int) (degreeCap : Nat) (length : low.length ≤ degreeCap) :
    SEAElkiesOriginalImageInputs.width low none ≤ max 4 (degreeCap+1) := by
  unfold SEAElkiesOriginalImageInputs.width SEAElkiesOriginalImageInputs.rootValues
  simp only [Option.getD_none,List.length_nil]
  omega

theorem original_initial_bound (csharp : Bool) (field : Nat) [Fact (Nat.Prime field)] (a b : Int) (low : List Int)
    (positive : 0 < low.length) (bounded : SEASeriesReductionWork.Bounded low field.size)
    (degreeCap : Nat) (length : low.length ≤ degreeCap) :
    SchoofPreparedStartContracts.initialBudget (SEAElkiesInitialDomain.context csharp field a b low positive) ≤
      initialPrice (SEAElkiesKernelPriceInputs.parameterHeight field a b) (max 4 (degreeCap+1)) := by
  have raw := SEAElkiesKernelPriceInputs.height_exact field (Fact.out : Nat.Prime field).pos a b low bounded
  exact initial_bound _ _ _ raw.le (original_width_bound low degreeCap length)

theorem original_constructor_cap_bound (csharp : Bool) (field : Nat) [Fact (Nat.Prime field)] (a b : Int) (low : List Int)
    (positive : 0 < low.length) (bounded : SEASeriesReductionWork.Bounded low field.size)
    (degreeCap : Nat) (length : low.length ≤ degreeCap) :
    SchoofRetryUniformBudget.constructorCap (SEAElkiesInitialDomain.context csharp field a b low positive) ≤
      constructorPrice (SEAElkiesKernelPriceInputs.parameterHeight field a b) (max 4 (degreeCap+1)) := by
  have raw := SEAElkiesKernelPriceInputs.height_exact field (Fact.out : Nat.Prime field).pos a b low bounded
  exact constructor_cap_bound _ _ _ raw.le (original_width_bound low degreeCap length)

end Cryptopals.CurvePreparedInputPrices
