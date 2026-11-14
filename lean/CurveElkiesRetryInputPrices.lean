import CurveElkiesScanInputPrices
import CurveRetrySplitInputPrices
import SEAElkiesInitializedRetry

set_option autoImplicit false
set_option Elab.async false

/-! Complete retained-visit, finite-parent-cap and initialized Elkies
retry prices. The existing recursive work/retained-state theorem is
instantiated from original inputs; no successful split tree is supplied. -/
namespace Cryptopals.CurveElkiesRetryInputPrices

open SchoofPointRuntime SEAElkiesRetainedRetryStep

def visitPrice (height input degree width level : Nat) : Nat :=
  CurveElkiesScanInputPrices.retainedPrice height input degree width level+
    CurveElkiesScanInputPrices.queryCap level*CurveQuotientQueryInputPrices.queryPrice height width (CurveElkiesScanInputPrices.queryCap level)

def parentPrice (height input degree width level : Nat) : Nat :=
  visitPrice height input degree width level+CurveRetrySplitInputPrices.splitPrice height width+
    SEAElkiesEagerAgreementWork.budget level.size

theorem agreement_mono (ell level : Nat) (within : ell ≤ level) :
    SEAElkiesEagerAgreementWork.budget ell.size ≤ SEAElkiesEagerAgreementWork.budget level.size := by
  have indices := Nat.size_le_size within
  unfold SEAElkiesEagerAgreementWork.budget
  gcongr

variable {p height width : Nat} [Fact (Nat.Prime p)]

omit [Fact (Nat.Prime p)] in
theorem visit_bound (origin ctx : Context p height width) (input : Inputs origin)
    (heightCap inputCap degreeCap widthCap level : Nat)
    (h : height ≤ heightCap) (i : SEAElkiesKernelPointWork.inputBits input.kernelLow input.kernelLead ≤ inputCap)
    (d : input.kernelLow.length ≤ degreeCap) (w : width ≤ widthCap) (e : input.ell ≤ level) :
    SEAElkiesRetryUniformBudget.visitPrice origin input ctx ≤ visitPrice heightCap inputCap degreeCap widthCap level := by
  let localInput := rebase origin ctx input
  have retained := CurveElkiesScanInputPrices.retained_bound ctx localInput heightCap inputCap degreeCap widthCap level h i d w e
  have count := CurveElkiesScanInputPrices.queries_bound ctx localInput level e
  have queried := CurveQuotientQueryInputPrices.context_query_bound ctx (SEAElkiesRetainedScanWork.queries ctx localInput)
    heightCap widthCap (CurveElkiesScanInputPrices.queryCap level) h w count
  have total := Nat.mul_le_mul count queried
  unfold SEAElkiesRetryUniformBudget.visitPrice visitPrice
  dsimp only [localInput] at retained total ⊢
  omega

theorem parent_bound (origin ctx : Context p height width) (input : Inputs origin)
    (heightCap inputCap degreeCap widthCap level : Nat)
    (h : height ≤ heightCap) (i : SEAElkiesKernelPointWork.inputBits input.kernelLow input.kernelLead ≤ inputCap)
    (d : input.kernelLow.length ≤ degreeCap) (w : width ≤ widthCap) (e : input.ell ≤ level) :
    SEAElkiesRetryUniformBudget.parentPrice origin input ctx ≤ parentPrice heightCap inputCap degreeCap widthCap level := by
  have visited := visit_bound origin ctx input heightCap inputCap degreeCap widthCap level h i d w e
  have split := CurveRetrySplitInputPrices.split_envelope_bound origin ctx heightCap widthCap h w
  have agreed := agreement_mono input.ell level e
  unfold SEAElkiesRetryUniformBudget.parentPrice parentPrice
  omega

theorem uniform_bound (origin : Context p height width) (input : Inputs origin)
    (heightCap inputCap degreeCap widthCap level : Nat)
    (h : height ≤ heightCap) (i : SEAElkiesKernelPointWork.inputBits input.kernelLow input.kernelLead ≤ inputCap)
    (d : input.kernelLow.length ≤ degreeCap) (w : width ≤ widthCap) (e : input.ell ≤ level) :
    SEAElkiesRetryUniformBudget.uniformBudget origin input ≤ parentPrice heightCap inputCap degreeCap widthCap level := by
  apply SchoofFiniteBudgetCap.cap_le origin (SEAElkiesRetryUniformBudget.parentPrice origin input)
  intro host degree _
  exact parent_bound origin (SchoofFiniteBudgetCap.template origin host degree) input heightCap inputCap degreeCap widthCap level h i d w e

theorem original_uniform_bound (csharp : Bool) (field : Nat) [Fact (Nat.Prime field)] (a b : Int) (ell : Nat) (low : List Int)
    (three : 3 ≤ ell) (positive : 0 < low.length) (bounded : SEASeriesReductionWork.Bounded low field.size)
    (level : Nat) (length : low.length ≤ level) (within : ell ≤ level) :
    SEAElkiesRetryUniformBudget.uniformBudget (SEAElkiesInitialDomain.context csharp field a b low positive)
      (SEAElkiesInitialDomain.inputs csharp field a b low ell three positive) ≤
      parentPrice (SEAElkiesKernelPriceInputs.parameterHeight field a b) field.size level (max 4 (level+1)) level := by
  have raw := SEAElkiesKernelPriceInputs.height_exact field (Fact.out : Nat.Prime field).pos a b low bounded
  have kernel := SEAElkiesKernelPriceInputs.bounded_input_bits field (Fact.out : Nat.Prime field).pos low bounded
  exact uniform_bound _ _ _ _ _ _ _ raw.le kernel length (CurvePreparedInputPrices.original_width_bound low level length) within

def initializedPrice (field : Nat) (a b : Int) (level : Nat) : Nat :=
  let h := SEAElkiesKernelPriceInputs.parameterHeight field a b
  let w := max 4 (level+1)
  CurvePreparedInputPrices.modulusPrice h w+CurvePreparedInputPrices.initialPrice h w+
    (4*level-1)*parentPrice h field.size level w level+6

theorem initialized_bound (csharp : Bool) (field : Nat) [Fact (Nat.Prime field)] (a b : Int) (ell : Nat) (low : List Int)
    (three : 3 ≤ ell) (positive : 0 < low.length) (bounded : SEASeriesReductionWork.Bounded low field.size)
    (level : Nat) (length : low.length ≤ level) (within : ell ≤ level) :
    SEAElkiesInitializedRetry.budget csharp field a b ell low three positive ≤ initializedPrice field a b level := by
  have raw := SEAElkiesKernelPriceInputs.height_exact field (Fact.out : Nat.Prime field).pos a b low bounded
  have width := CurvePreparedInputPrices.original_width_bound low level length
  have modulus := CurvePreparedInputPrices.modulus_bound csharp _ _
    (SEAElkiesKernelPriceInputs.parameterHeight field a b) (max 4 (level+1)) raw.le width
  have initial := CurvePreparedInputPrices.original_initial_bound csharp field a b low positive bounded level length
  have parents := original_uniform_bound csharp field a b ell low three positive bounded level length within
  have count : 4*low.length-1 ≤ 4*level-1 := by omega
  have recursive := Nat.mul_le_mul count parents
  unfold SEAElkiesInitializedRetry.budget initializedPrice
  dsimp only
  omega

theorem complete_cost (csharp : Bool) (field : Nat) [Fact (Nat.Prime field)] (a b : Int) (ell : Nat) (low : List Int)
    (three : 3 ≤ ell) (positive : 0 < low.length) (bounded : SEASeriesReductionWork.Bounded low field.size)
    (level : Nat) (length : low.length ≤ level) (within : ell ≤ level) (large : 3 < field)
    (screens : (SEAKernelGcdScreens.compute csharp field a b low).accepted=true) :
    (SEAElkiesInitializedRetry.execute csharp field a b ell low three positive large screens).cost+
      (SEAElkiesInitializedRetry.execute csharp field a b ell low three positive large screens).retained ≤ initializedPrice field a b level :=
  (SEAElkiesInitializedRetry.complete_cost csharp field a b ell low three positive large screens).trans
    (initialized_bound csharp field a b ell low three positive bounded level length within)

end Cryptopals.CurveElkiesRetryInputPrices
