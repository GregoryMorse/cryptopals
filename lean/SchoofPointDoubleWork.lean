import SchoofPointBranchRules
import SchoofPointExceptionValues

set_option autoImplicit false

/-! Full source double reports. Certified queries short-circuit; Python's
base-method literal guards are still executed and charged. Their false
branches follow from the actual query replies. No successful attempt or
nonzero-coordinate premise is required by the public report theorem. -/
namespace Cryptopals.SchoofPointDoubleWork

open SchoofSignedProductWork SchoofUnitCacheLookupWork
open SchoofPointRuntime SchoofReachedWork SchoofPointRegisters SchoofPointSchedules
open SchoofPointScheduleBounds SchoofPointBranchRules SchoofPointFieldLaws
open SchoofPointExceptionValues

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def infinite (ctx : Context p height width) : Point :=
  SchoofIntegerProjective.infinity (manualArithmetic ctx)

def coefficient (ctx : Context p height width) (input : List Int) : Value :=
  (SchoofCubicCacheWork.manual p ctx.initial input,[])

noncomputable def formula (ctx : Context p height width) (input : List Int) (point : Point) : Point :=
  SchoofIntegerProjective.doubleFormula (manualArithmetic ctx) (coefficient ctx input) point

def body (ctx : Context p height width) (input : List Int) (point : Point) : Run Runtime Value Point :=
  SchoofReachedWork.bind (pointRun ctx input doubleBody (seed point point) 23 27 29)
    (fun result => returnRun result 16)

def bodyBudget (ctx : Context p height width) : Nat := budget ctx doubleBody+18

theorem body_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (point : Point) (good : GoodPoint p height width point) :
    Checked ctx 0 (bodyBudget ctx) (body ctx input point) (.ok (formula ctx input point)) (GoodPoint p height width) := by
  have head := double_body_checked ctx input inputBound (seed point point) (seed_good point point good good)
  rw [seed_left] at head
  have result := checked_bind_known ctx 0 (budget ctx doubleBody+1) 0 16
    (pointRun ctx input doubleBody (seed point point) 23 27 29)
    (fun result => returnRun result 16) (formula ctx input point) (.ok (formula ctx input point))
    (GoodPoint p height width) (GoodPoint p height width) head
    (fun knownGood => return_checked ctx (formula ctx input point) 16 (GoodPoint p height width) knownGood)
  simpa only [body,bodyBudget,Nat.add_zero,Nat.add_assoc] using result

noncomputable def baseDouble (ctx : Context p height width) (input : List Int) (point : Point) : Run Runtime Value Point :=
  literalGuard point.z (returnRun (infinite ctx) 16)
    (literalGuard point.y (returnRun (infinite ctx) 16) (body ctx input point))

def finiteBudget (ctx : Context p height width) : Nat :=
  bodyBudget ctx+2*equalityBudget height width+6

theorem base_double_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (point : Point) (good : GoodPoint p height width point)
    (zNonzero : point.z≠([],[])) (yNonzero : point.y≠([],[])) :
    Checked ctx 0 (finiteBudget ctx) (baseDouble ctx input point) (.ok (formula ctx input point))
      (GoodPoint p height width) := by
  have inner := literal_guard_false_checked ctx point.y good.2.1 yNonzero
    0 (bodyBudget ctx) (returnRun (infinite ctx) 16) (body ctx input point)
    (.ok (formula ctx input point)) (GoodPoint p height width) (body_checked ctx input inputBound point good)
  have outer := literal_guard_false_checked ctx point.z good.2.2 zNonzero
    0 ((equalityBudget height width+2)+bodyBudget ctx+1) (returnRun (infinite ctx) 16)
    (literalGuard point.y (returnRun (infinite ctx) 16) (body ctx input point))
    (.ok (formula ctx input point)) (GoodPoint p height width) inner
  have same : (equalityBudget height width+2)+((equalityBudget height width+2)+bodyBudget ctx+1)+1=
      finiteBudget ctx := by unfold finiteBudget; omega
  simpa only [baseDouble,same] using outer

noncomputable def finiteDouble (ctx : Context p height width) (input : List Int) (point : Point) : Run Runtime Value Point :=
  if ctx.csharp then body ctx input point else baseDouble ctx input point

theorem finite_double_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (point : Point) (good : GoodPoint p height width point)
    (zNonzero : point.z≠([],[])) (yNonzero : point.y≠([],[])) :
    Checked ctx 0 (finiteBudget ctx) (finiteDouble ctx input point) (.ok (formula ctx input point))
      (GoodPoint p height width) := by
  cases host : ctx.csharp with
  | false =>
      simpa only [finiteDouble,host,Bool.false_eq_true,↓reduceIte] using
        base_double_checked ctx input inputBound point good zNonzero yNonzero
  | true =>
      have actual := body_checked ctx input inputBound point good
      have widened := checked_weaken ctx 0 (bodyBudget ctx) 0 (finiteBudget ctx) (body ctx input point)
        (.ok (formula ctx input point)) (GoodPoint p height width) actual le_rfl (by unfold finiteBudget; omega)
      simpa only [finiteDouble,host,↓reduceIte] using widened

noncomputable def doubleHost (ctx : Context p height width) (input : List Int) (point : Point) : Run Runtime Value Point :=
  SchoofReachedWork.bind (query ctx point.z) (fun zZero =>
    if zZero then returnRun (infinite ctx) 16 else
      SchoofReachedWork.bind (query ctx point.y) (fun yZero =>
        if yZero then returnRun (infinite ctx) 16 else finiteDouble ctx input point))

noncomputable def doubleReference (ctx : Context p height width) (input : List Int) (point : Point) : Except Value Point :=
  toExcept (SchoofIntegerExceptions.doubleHost (manualArithmetic ctx) (coefficient ctx input) point)

def doubleBudget (ctx : Context p height width) : Nat := finiteBudget ctx+2

theorem double_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (point : Point) (good : GoodPoint p height width point) :
    Checked ctx 2 (doubleBudget ctx) (doubleHost ctx input point) (doubleReference ctx input point)
      (GoodPoint p height width) := by
  have finish := return_checked ctx (infinite ctx) 16 (GoodPoint p height width) (infinity_good ctx)
  have finishBound : 16 ≤ finiteBudget ctx := by unfold finiteBudget bodyBudget; omega
  have afterY : ∀ zReply, uncached ctx point.z=some zReply →
      Checked ctx 1 (finiteBudget ctx+1)
        (if zReply then returnRun (infinite ctx) 16 else
          SchoofReachedWork.bind (query ctx point.y) (fun yZero =>
            if yZero then returnRun (infinite ctx) 16 else finiteDouble ctx input point))
        (if zReply then .ok (infinite ctx) else
          (optionResult point.y (uncached ctx point.y)).bind
            (fun yZero => .ok (if yZero then infinite ctx else formula ctx input point)))
        (GoodPoint p height width) := by
    intro zReply selectedZ
    cases zReply with
    | true =>
        exact checked_weaken ctx 0 16 1 (finiteBudget ctx+1) (returnRun (infinite ctx) 16)
          (.ok (infinite ctx)) (GoodPoint p height width) finish (by omega) (by omega)
    | false =>
        have zNonzero := uncached_false_nonzero ctx point.z selectedZ
        have inner := query_then_checked ctx point.y good.2.1 0 (finiteBudget ctx)
          (fun yZero => if yZero then returnRun (infinite ctx) 16 else finiteDouble ctx input point)
          (fun yZero => .ok (if yZero then infinite ctx else formula ctx input point))
          (GoodPoint p height width) (fun yReply selectedY => by
            cases yReply with
            | true =>
                exact checked_weaken ctx 0 16 0 (finiteBudget ctx) (returnRun (infinite ctx) 16)
                  (.ok (infinite ctx)) (GoodPoint p height width) finish le_rfl finishBound
            | false =>
                exact finite_double_checked ctx input inputBound point good zNonzero
                  (uncached_false_nonzero ctx point.y selectedY))
        simpa only [Bool.false_eq_true,↓reduceIte,Nat.zero_add] using inner
  have result := query_then_checked ctx point.z good.2.2 1 (finiteBudget ctx+1)
    (fun zZero => if zZero then returnRun (infinite ctx) 16 else
      SchoofReachedWork.bind (query ctx point.y) (fun yZero =>
        if yZero then returnRun (infinite ctx) 16 else finiteDouble ctx input point))
    (fun zZero => if zZero then .ok (infinite ctx) else
      (optionResult point.y (uncached ctx point.y)).bind
        (fun yZero => .ok (if yZero then infinite ctx else formula ctx input point)))
    (GoodPoint p height width) afterY
  simpa only [doubleHost,doubleReference,double_result,manual_check,
    infinite,formula,doubleBudget,Nat.zero_add,Nat.add_assoc] using result

theorem double_split_query (ctx : Context p height width) (input : List Int) (point : Point) (value : Value)
    (failed : doubleReference ctx input point=.error value) : uncached ctx value=none :=
  failed_query (manualArithmetic ctx)
    (SchoofIntegerExceptions.doubleHost (manualArithmetic ctx) (coefficient ctx input) point) value failed

end Cryptopals.SchoofPointDoubleWork
