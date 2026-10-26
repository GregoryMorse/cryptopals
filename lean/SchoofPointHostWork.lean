import SchoofPointPythonAdditionWork
import SchoofPointEqualityWork

set_option autoImplicit false

/-! Public host-policy reports and their derived field meanings. Actual
successful reports refine the established projective field operations;
actual errors identify the exact failed coordinate query. The arithmetic
laws and both-sign norm facts are theorems, not interface premises. -/
namespace Cryptopals.SchoofPointHostWork

open Polynomial SchoofSignedProductWork SchoofUnitCacheLookupWork
open SchoofPointRuntime SchoofReachedWork SchoofPointRegisters SchoofPointSchedules
open SchoofPointScheduleBounds SchoofPointBranchRules SchoofPointExceptionValues
open SchoofPointFieldLaws SchoofPairPowerMeaning

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def addHost (ctx : Context p height width) (input : List Int) (left right : Point) : Run Runtime Value Point :=
  if ctx.csharp then SchoofPointAdditionWork.addHost ctx input left right
  else SchoofPointPythonAdditionWork.addHost ctx input left right

def addBudget (ctx : Context p height width) : Nat :=
  if ctx.csharp then SchoofPointAdditionWork.addBudget ctx else SchoofPointPythonAdditionWork.addBudget ctx

theorem add_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right) :
    Checked ctx 6 (addBudget ctx) (addHost ctx input left right)
      (SchoofPointAdditionWork.addReference ctx input left right) (GoodPoint p height width) := by
  cases host : ctx.csharp with
  | true =>
      simpa only [addHost,addBudget,host,↓reduceIte] using
        SchoofPointAdditionWork.add_checked ctx input inputBound left right hl hr
  | false =>
      simpa only [addHost,addBudget,host,Bool.false_eq_true,↓reduceIte] using
        SchoofPointPythonAdditionWork.add_checked ctx input inputBound left right hl hr

theorem double_failed_query (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (point : Point) (good : GoodPoint p height width point)
    (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (SchoofPointDoubleWork.doubleHost ctx input point state).result=.error value) :
    uncached ctx value=none :=
  SchoofPointDoubleWork.double_split_query ctx input point value
    ((SchoofPointDoubleWork.double_checked ctx input inputBound point good state valid).1.symm.trans failed)

theorem same_failed_query (ctx : Context p height width) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right)
    (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (SchoofPointEqualityWork.samePoint ctx left right state).result=.error value) :
    uncached ctx value=none :=
  SchoofPointEqualityWork.same_split_query ctx left right value
    ((SchoofPointEqualityWork.same_checked ctx left right hl hr state valid).1.symm.trans failed)

theorem add_failed_query (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right)
    (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (addHost ctx input left right state).result=.error value) :
    uncached ctx value=none :=
  SchoofPointAdditionWork.add_split_query ctx input left right value
    ((add_checked ctx input inputBound left right hl hr state valid).1.symm.trans failed)

variable {K : Type*} [Field K] [DecidableEq K]

theorem double_reference_field (ctx : Context p height width) (input : List Int)
    (hom : ZMod p →+* K) (x y : K)
    (root : (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x ctx.cubic) (point result : Point)
    (returned : SchoofPointDoubleWork.doubleReference ctx input point=.ok result) :
    SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) result=
      SchoofProjective.doubleHost (polyAt p hom x input)
        (SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) point) := by
  have optionReturn := congrArg Except.toOption returned
  change (toExcept (SchoofIntegerExceptions.doubleHost (manualArithmetic ctx)
    (SchoofPointDoubleWork.coefficient ctx input) point)).toOption=some result at optionReturn
  rw [erase_result,SchoofIntegerExceptions.erase_doubleHost] at optionReturn
  have meaning := SchoofIntegerProjective.doubleHost_meaning (manualArithmetic ctx) (evaluatePair p hom x y)
    (laws ctx hom x y root curve) (SchoofPointDoubleWork.coefficient ctx input) point result optionReturn
  simpa only [SchoofPointDoubleWork.coefficient,coefficient_at ctx hom x y root input] using meaning

theorem same_reference_field (ctx : Context p height width) (hom : ZMod p →+* K) (x y : K)
    (root : (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x ctx.cubic) (left right : Point) (result : Bool)
    (returned : SchoofPointEqualityWork.sameReference ctx left right=.ok result) :
    SchoofProjective.samePoint (SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) left)
      (SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) right) ↔ result=true := by
  have optionReturn := congrArg Except.toOption returned
  change (toExcept (SchoofIntegerExceptions.samePoint (manualArithmetic ctx) left right)).toOption=some result at optionReturn
  rw [erase_result,SchoofIntegerExceptions.erase_samePoint] at optionReturn
  exact SchoofIntegerTraceScan.samePoint_meaning (manualArithmetic ctx) (evaluatePair p hom x y)
    (laws ctx hom x y root curve) left right result optionReturn

theorem add_reference_field (ctx : Context p height width) (input : List Int)
    (hom : ZMod p →+* K) (x y : K)
    (root : (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x ctx.cubic) (left right result : Point)
    (returned : SchoofPointAdditionWork.addReference ctx input left right=.ok result) :
    SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) result=
      SchoofProjective.addHost (polyAt p hom x input)
        (SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) left)
        (SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) right) := by
  have optionReturn := congrArg Except.toOption returned
  change (toExcept (SchoofIntegerExceptions.addHost (manualArithmetic ctx)
    (SchoofPointDoubleWork.coefficient ctx input) left right)).toOption=some result at optionReturn
  rw [erase_result,SchoofIntegerExceptions.erase_addHost] at optionReturn
  have meaning := SchoofIntegerProjective.addHost_meaning (manualArithmetic ctx) (evaluatePair p hom x y)
    (laws ctx hom x y root curve) (SchoofPointDoubleWork.coefficient ctx input) left right result optionReturn
  simpa only [SchoofPointDoubleWork.coefficient,coefficient_at ctx hom x y root input] using meaning

theorem double_field (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (point : Point) (good : GoodPoint p height width point)
    (state : Runtime) (valid : Valid ctx state) (hom : ZMod p →+* K) (x y : K)
    (root : (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x ctx.cubic) (result : Point)
    (returned : (SchoofPointDoubleWork.doubleHost ctx input point state).result=.ok result) :
    SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) result=
      SchoofProjective.doubleHost (polyAt p hom x input)
        (SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) point) :=
  double_reference_field ctx input hom x y root curve point result
    ((SchoofPointDoubleWork.double_checked ctx input inputBound point good state valid).1.symm.trans returned)

theorem same_field (ctx : Context p height width) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right)
    (state : Runtime) (valid : Valid ctx state) (hom : ZMod p →+* K) (x y : K)
    (root : (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x ctx.cubic) (result : Bool)
    (returned : (SchoofPointEqualityWork.samePoint ctx left right state).result=.ok result) :
    SchoofProjective.samePoint (SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) left)
      (SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) right) ↔ result=true :=
  same_reference_field ctx hom x y root curve left right result
    ((SchoofPointEqualityWork.same_checked ctx left right hl hr state valid).1.symm.trans returned)

theorem add_field (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right)
    (state : Runtime) (valid : Valid ctx state) (hom : ZMod p →+* K) (x y : K)
    (root : (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])).eval₂ hom x=0)
    (curve : y*y=polyAt p hom x ctx.cubic) (result : Point)
    (returned : (addHost ctx input left right state).result=.ok result) :
    SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) result=
      SchoofProjective.addHost (polyAt p hom x input)
        (SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) left)
        (SchoofIntegerProjective.mapPoint (evaluatePair p hom x y) right) :=
  add_reference_field ctx input hom x y root curve left right result
    ((add_checked ctx input inputBound left right hl hr state valid).1.symm.trans returned)

end Cryptopals.SchoofPointHostWork
