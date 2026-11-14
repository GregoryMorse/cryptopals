import CurveFrobeniusInputPrices
import SchoofPointHostWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete source point-schedule prices in original bit/width envelopes.
Every literal scale, cubic read, repeated Python front, C# distinct/double
choice and equality block is kept. Unit-query counts remain the separate
source consumer already priced by CurveQuotientQueryInputPrices. -/
namespace Cryptopals.CurvePointInputPrices

open SchoofPointRuntime SchoofPointRegisters SchoofPointSchedules

def addPrice (height width : Nat) : Nat := 2*CurveQuotientQueryInputPrices.sumPrice height width+4
def negPrice (height width : Nat) : Nat := 2*SchoofCanonicalNegationWork.budget height width+4
def subPrice (height width : Nat) : Nat := negPrice height width+addPrice height width+2
def scalePrice (height input width : Nat) : Nat := CurveFrobeniusInputPrices.pairProductPrice height width+(input+height+1)^2+6

theorem add_bound (bits degree width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SchoofPairLinearWork.addBudget bits degree width ≤ addPrice bitsCap widthCap := by
  have summed := CurveQuotientQueryInputPrices.sum_bound bits degree width bitsCap widthCap height modulus length
  unfold SchoofPairLinearWork.addBudget addPrice
  omega

theorem neg_bound (bits width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (length : width ≤ widthCap) :
    SchoofPairLinearWork.negBudget bits width ≤ negPrice bitsCap widthCap := by
  have negative := CurveQuotientQueryInputPrices.negation_mono bits width bitsCap widthCap height length
  unfold SchoofPairLinearWork.negBudget negPrice
  omega

theorem sub_bound (bits degree width bitsCap widthCap : Nat) (height : bits ≤ bitsCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SchoofPairLinearWork.subBudget bits degree width ≤ subPrice bitsCap widthCap := by
  have negative := neg_bound bits width bitsCap widthCap height length
  have added := add_bound bits degree width bitsCap widthCap height modulus length
  unfold SchoofPairLinearWork.subBudget subPrice
  omega

theorem scale_bound (bits input degree width bitsCap inputCap widthCap : Nat)
    (height : bits ≤ bitsCap) (raw : input ≤ inputCap) (modulus : degree ≤ widthCap) (length : width ≤ widthCap) :
    SchoofPairScaleWork.budget bits input degree width ≤ scalePrice bitsCap inputCap widthCap := by
  have multiplied := CurveFrobeniusInputPrices.pair_product_bound bits degree width bitsCap widthCap height modulus length
  unfold SchoofPairScaleWork.budget scalePrice
  gcongr

def operationPrice (height width : Nat) : Operation → Nat
  | .add _ _ => addPrice height width
  | .sub _ _ => subPrice height width
  | .mul _ _ => CurveFrobeniusInputPrices.pairProductPrice height width
  | .scale _ scalar => scalePrice height scalar.natAbs.size width
  | .coefficient => CurveReductionInputPrices.reductionPrice height width+2
  | .copy _ => 0

def programPrice (height width : Nat) : List Instruction → Nat
  | [] => 0
  | first::rest => operationPrice height width first.operation+programPrice height width rest+2

def doublePrice (height width : Nat) : Nat :=
  programPrice height width doubleBody+2*SchoofUnitCacheLookupWork.equalityBudget height width+26

def tailPrice (height width : Nat) : Nat := programPrice height width distinctTail+18

def csharpAddPrice (height width : Nat) : Nat :=
  programPrice height width csharpFront+max (tailPrice height width) (doublePrice height width+1)+4

def pythonBasePrice (height width : Nat) : Nat :=
  programPrice height width csharpFront+tailPrice height width+3*SchoofUnitCacheLookupWork.equalityBudget height width+10

def pythonRPrice (height width : Nat) : Nat := programPrice height width pythonR+doublePrice height width+2

def pythonAddPrice (height width : Nat) : Nat :=
  programPrice height width pythonH+max (pythonBasePrice height width) (pythonRPrice height width)+4

def hostAddPrice (height width : Nat) : Nat := max (csharpAddPrice height width) (pythonAddPrice height width)

def samePrice (height width : Nat) : Nat := programPrice height width sameX+programPrice height width sameY+5

variable {p height width : Nat} [Fact (Nat.Prime p)]

omit [Fact (Nat.Prime p)] in
theorem operation_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) (op : Operation) :
    SchoofPointRegisters.operationBudget ctx op ≤ operationPrice heightCap widthCap op := by
  have degree := ctx.degreeBound.trans w
  cases op with
  | add left right => exact add_bound height ctx.initial.length width heightCap widthCap h degree w
  | sub left right => exact sub_bound height ctx.initial.length width heightCap widthCap h degree w
  | mul left right => exact CurveFrobeniusInputPrices.pair_product_bound height ctx.initial.length width heightCap widthCap h degree w
  | scale source scalar => exact scale_bound height scalar.natAbs.size ctx.initial.length width heightCap scalar.natAbs.size widthCap h (Nat.le_refl _) degree w
  | coefficient => exact Nat.add_le_add_right (CurveReductionInputPrices.reduction_bound height ctx.initial.length width heightCap widthCap h degree w) 2
  | copy source => exact Nat.le_refl _

omit [Fact (Nat.Prime p)] in
theorem program_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) (code : List Instruction) :
    SchoofPointRegisters.budget ctx code ≤ programPrice heightCap widthCap code := by
  induction code with
  | nil => exact Nat.le_refl _
  | cons first rest ih =>
      have op := operation_bound ctx heightCap widthCap h w first.operation
      change SchoofPointRegisters.operationBudget ctx first.operation+SchoofPointRegisters.budget ctx rest+2 ≤
        operationPrice heightCap widthCap first.operation+programPrice heightCap widthCap rest+2
      omega

omit [Fact (Nat.Prime p)] in
theorem double_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofPointDoubleWork.doubleBudget ctx ≤ doublePrice heightCap widthCap := by
  have body := program_bound ctx heightCap widthCap h w doubleBody
  have equal := CurveQuotientQueryInputPrices.equality_mono height width heightCap widthCap h w
  unfold SchoofPointDoubleWork.doubleBudget SchoofPointDoubleWork.finiteBudget SchoofPointDoubleWork.bodyBudget doublePrice
  omega

omit [Fact (Nat.Prime p)] in
theorem csharp_add_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofPointAdditionWork.addBudget ctx ≤ csharpAddPrice heightCap widthCap := by
  have front := program_bound ctx heightCap widthCap h w csharpFront
  have tail := program_bound ctx heightCap widthCap h w distinctTail
  have doubled := double_bound ctx heightCap widthCap h w
  have tailBound : SchoofPointAdditionWork.tailBudget ctx ≤ tailPrice heightCap widthCap := by
    unfold SchoofPointAdditionWork.tailBudget tailPrice
    omega
  have choice := max_le_max tailBound (Nat.add_le_add_right doubled 1)
  unfold SchoofPointAdditionWork.addBudget SchoofPointAdditionWork.finiteBudget SchoofPointAdditionWork.choiceBudget csharpAddPrice
  omega

omit [Fact (Nat.Prime p)] in
theorem python_add_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofPointPythonAdditionWork.addBudget ctx ≤ pythonAddPrice heightCap widthCap := by
  have front := program_bound ctx heightCap widthCap h w csharpFront
  have tail := program_bound ctx heightCap widthCap h w distinctTail
  have same := CurveQuotientQueryInputPrices.equality_mono height width heightCap widthCap h w
  have doubled := double_bound ctx heightCap widthCap h w
  have rBlock := program_bound ctx heightCap widthCap h w pythonR
  have hBlock := program_bound ctx heightCap widthCap h w pythonH
  have base : SchoofPointPythonAdditionWork.baseBudget ctx ≤ pythonBasePrice heightCap widthCap := by
    unfold SchoofPointPythonAdditionWork.baseBudget SchoofPointPythonAdditionWork.baseFiniteBudget SchoofPointAdditionWork.tailBudget
      pythonBasePrice tailPrice
    omega
  have rBudget : SchoofPointPythonAdditionWork.rBudget ctx ≤ pythonRPrice heightCap widthCap := by
    unfold SchoofPointPythonAdditionWork.rBudget pythonRPrice
    omega
  have choice := max_le_max base rBudget
  unfold SchoofPointPythonAdditionWork.addBudget SchoofPointPythonAdditionWork.finiteBudget SchoofPointPythonAdditionWork.choiceBudget pythonAddPrice
  omega

omit [Fact (Nat.Prime p)] in
theorem host_add_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofPointHostWork.addBudget ctx ≤ hostAddPrice heightCap widthCap := by
  have csharp := csharp_add_bound ctx heightCap widthCap h w
  have python := python_add_bound ctx heightCap widthCap h w
  unfold SchoofPointHostWork.addBudget hostAddPrice
  split_ifs
  · exact csharp.trans (Nat.le_max_left _ _)
  · exact python.trans (Nat.le_max_right _ _)

omit [Fact (Nat.Prime p)] in
theorem equality_bound (ctx : Context p height width) (heightCap widthCap : Nat) (h : height ≤ heightCap) (w : width ≤ widthCap) :
    SchoofPointEqualityWork.sameBudget ctx ≤ samePrice heightCap widthCap := by
  have xBlock := program_bound ctx heightCap widthCap h w sameX
  have yBlock := program_bound ctx heightCap widthCap h w sameY
  unfold SchoofPointEqualityWork.sameBudget SchoofPointEqualityWork.coordinateBudget samePrice
  omega

end Cryptopals.CurvePointInputPrices
