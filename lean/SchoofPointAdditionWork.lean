import SchoofPointDoubleWork

set_option autoImplicit false

/-! Complete CSharp addition. The whole front, including r, is evaluated
before its h query. Every equal/vertical/early-return/split path retains
the actual arithmetic state and reached work. -/
namespace Cryptopals.SchoofPointAdditionWork

open SchoofSignedProductWork SchoofUnitCacheLookupWork
open SchoofPointRuntime SchoofReachedWork SchoofPointRegisters SchoofPointSchedules
open SchoofPointScheduleBounds SchoofPointBranchRules SchoofPointExceptionValues

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def infinite (ctx : Context p height width) : Point := SchoofPointDoubleWork.infinite ctx

def tailReference (ctx : Context p height width) (input : List Int) (registers : Registers) : Point :=
  pointAt (reference ctx input distinctTail registers) 26 30 32

def tailPoint (ctx : Context p height width) (input : List Int) (registers : Registers) : Run Runtime Value Point :=
  SchoofReachedWork.bind (pointRun ctx input distinctTail registers 26 30 32)
    (fun point => returnRun point 16)

def tailBudget (ctx : Context p height width) : Nat := budget ctx distinctTail+18

theorem tail_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (registers : Registers)
    (good : GoodRegisters p height width registers) :
    Checked ctx 0 (tailBudget ctx) (tailPoint ctx input registers) (.ok (tailReference ctx input registers))
      (GoodPoint p height width) := by
  have joined := checked_bind_known ctx 0 (budget ctx distinctTail+1) 0 16
    (pointRun ctx input distinctTail registers 26 30 32) (fun point => returnRun point 16)
    (tailReference ctx input registers) (.ok (tailReference ctx input registers))
    (GoodPoint p height width) (GoodPoint p height width)
    (point_run_checked ctx input inputBound distinctTail registers good 26 30 32)
    (fun knownGood => return_checked ctx (tailReference ctx input registers) 16 (GoodPoint p height width) knownGood)
  simpa only [tailPoint,tailBudget,Nat.add_zero,Nat.add_assoc] using joined

def choiceBudget (ctx : Context p height width) : Nat :=
  max (tailBudget ctx) (SchoofPointDoubleWork.doubleBudget ctx+1)

noncomputable def afterFront (ctx : Context p height width) (input : List Int) (left : Point)
    (registers : Registers) : Run Runtime Value Point :=
  SchoofReachedWork.bind (query ctx (registers 18)) (fun hZero =>
    if hZero then SchoofReachedWork.bind (query ctx (registers 19)) (fun rZero =>
      if rZero then SchoofPointDoubleWork.doubleHost ctx input left else returnRun (infinite ctx) 16)
    else tailPoint ctx input registers)

noncomputable def afterReference (ctx : Context p height width) (input : List Int) (left : Point)
    (registers : Registers) : Except Value Point :=
  (optionResult (registers 18) (uncached ctx (registers 18))).bind (fun hZero =>
    if hZero then (optionResult (registers 19) (uncached ctx (registers 19))).bind (fun rZero =>
      if rZero then SchoofPointDoubleWork.doubleReference ctx input left else .ok (infinite ctx))
    else .ok (tailReference ctx input registers))

theorem after_front_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left : Point) (leftGood : GoodPoint p height width left)
    (registers : Registers) (good : GoodRegisters p height width registers) :
    Checked ctx 4 (choiceBudget ctx+1) (afterFront ctx input left registers)
      (afterReference ctx input left registers) (GoodPoint p height width) := by
  have finish := return_checked ctx (infinite ctx) 16 (GoodPoint p height width) (infinity_good ctx)
  have doubleSmall : 16 ≤ SchoofPointDoubleWork.doubleBudget ctx := by
    unfold SchoofPointDoubleWork.doubleBudget SchoofPointDoubleWork.finiteBudget SchoofPointDoubleWork.bodyBudget
    omega
  have afterR := query_then_checked ctx (registers 19) (good 19) 2 (SchoofPointDoubleWork.doubleBudget ctx)
    (fun rZero => if rZero then SchoofPointDoubleWork.doubleHost ctx input left else returnRun (infinite ctx) 16)
    (fun rZero => if rZero then SchoofPointDoubleWork.doubleReference ctx input left else .ok (infinite ctx))
    (GoodPoint p height width) (fun flag _ => by
      cases flag with
      | true =>
          exact SchoofPointDoubleWork.double_checked ctx input inputBound left leftGood
      | false =>
          exact checked_weaken ctx 0 16 2 (SchoofPointDoubleWork.doubleBudget ctx)
            (returnRun (infinite ctx) 16) (.ok (infinite ctx)) (GoodPoint p height width) finish (by omega) doubleSmall)
  have afterRBound := checked_weaken ctx 3 (SchoofPointDoubleWork.doubleBudget ctx+1) 3 (choiceBudget ctx)
    (SchoofReachedWork.bind (query ctx (registers 19)) (fun rZero =>
      if rZero then SchoofPointDoubleWork.doubleHost ctx input left else returnRun (infinite ctx) 16))
    ((optionResult (registers 19) (uncached ctx (registers 19))).bind (fun rZero =>
      if rZero then SchoofPointDoubleWork.doubleReference ctx input left else .ok (infinite ctx)))
    (GoodPoint p height width) (by simpa only [Nat.zero_add] using afterR) le_rfl
    (Nat.le_max_right (tailBudget ctx) (SchoofPointDoubleWork.doubleBudget ctx+1))
  have tailBound := checked_weaken ctx 0 (tailBudget ctx) 3 (choiceBudget ctx)
    (tailPoint ctx input registers) (.ok (tailReference ctx input registers)) (GoodPoint p height width)
    (tail_checked ctx input inputBound registers good) (by omega)
    (Nat.le_max_left (tailBudget ctx) (SchoofPointDoubleWork.doubleBudget ctx+1))
  have joined := query_then_checked ctx (registers 18) (good 18) 3 (choiceBudget ctx)
    (fun hZero => if hZero then
      SchoofReachedWork.bind (query ctx (registers 19)) (fun rZero =>
        if rZero then SchoofPointDoubleWork.doubleHost ctx input left else returnRun (infinite ctx) 16)
      else tailPoint ctx input registers)
    (fun hZero => if hZero then
      (optionResult (registers 19) (uncached ctx (registers 19))).bind (fun rZero =>
        if rZero then SchoofPointDoubleWork.doubleReference ctx input left else .ok (infinite ctx))
      else .ok (tailReference ctx input registers))
    (GoodPoint p height width) (fun flag _ => by
      cases flag with
      | true =>
          simpa only [↓reduceIte] using afterRBound
      | false =>
          simpa only [Bool.false_eq_true,↓reduceIte] using tailBound)
  simpa only [afterFront,afterReference,Nat.zero_add] using joined

noncomputable def finiteAdd (ctx : Context p height width) (input : List Int) (left right : Point) : Run Runtime Value Point :=
  SchoofReachedWork.bind (run ctx input csharpFront (seed left right)) (afterFront ctx input left)

noncomputable def finiteReference (ctx : Context p height width) (input : List Int) (left right : Point) : Except Value Point :=
  afterReference ctx input left (reference ctx input csharpFront (seed left right))

def finiteBudget (ctx : Context p height width) : Nat := budget ctx csharpFront+choiceBudget ctx+2

theorem finite_add_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right) :
    Checked ctx 4 (finiteBudget ctx) (finiteAdd ctx input left right) (finiteReference ctx input left right)
      (GoodPoint p height width) := by
  have joined := checked_bind_known ctx 0 (budget ctx csharpFront) 4 (choiceBudget ctx+1)
    (run ctx input csharpFront (seed left right)) (afterFront ctx input left)
    (reference ctx input csharpFront (seed left right)) (finiteReference ctx input left right)
    (GoodRegisters p height width) (GoodPoint p height width)
    (run_checked ctx input inputBound csharpFront (seed left right) (seed_good left right hl hr))
    (fun knownGood => after_front_checked ctx input inputBound left hl _ knownGood)
  simpa only [finiteAdd,finiteBudget,Nat.zero_add,Nat.add_assoc] using joined

theorem finite_reference_source (ctx : Context p height width) (input : List Int) (left right : Point) :
    finiteReference ctx input left right=
      (checkValue (manualArithmetic ctx) (SchoofIntegerProjective.crossX (manualArithmetic ctx) left right)).bind
        (fun hZero => if hZero then
          (checkValue (manualArithmetic ctx) (SchoofIntegerProjective.crossY (manualArithmetic ctx) left right)).bind
            (fun rZero => if rZero then SchoofPointDoubleWork.doubleReference ctx input left else .ok (infinite ctx))
          else .ok (SchoofIntegerProjective.addDistinctFormula (manualArithmetic ctx) left right)) := by
  have hMeaning := csharp_h_reference ctx input (seed left right)
  have rMeaning := csharp_r_reference ctx input (seed left right)
  have tailMeaning := distinct_reference ctx input (seed left right)
  rw [seed_left,seed_right] at hMeaning rMeaning tailMeaning
  change tailReference ctx input (reference ctx input csharpFront (seed left right))=
    SchoofIntegerProjective.addDistinctFormula (manualArithmetic ctx) left right at tailMeaning
  unfold finiteReference afterReference
  rw [hMeaning,rMeaning,tailMeaning]
  simp only [manual_check]

noncomputable def addHost (ctx : Context p height width) (input : List Int) (left right : Point) : Run Runtime Value Point :=
  SchoofReachedWork.bind (query ctx left.z) (fun leftZero =>
    if leftZero then returnRun right 16 else
      SchoofReachedWork.bind (query ctx right.z) (fun rightZero =>
        if rightZero then returnRun left 16 else finiteAdd ctx input left right))

noncomputable def addReference (ctx : Context p height width) (input : List Int) (left right : Point) : Except Value Point :=
  toExcept (SchoofIntegerExceptions.addHost (manualArithmetic ctx) (SchoofPointDoubleWork.coefficient ctx input) left right)

def addBudget (ctx : Context p height width) : Nat := finiteBudget ctx+2

theorem add_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right) :
    Checked ctx 6 (addBudget ctx) (addHost ctx input left right) (addReference ctx input left right)
      (GoodPoint p height width) := by
  have full := finite_add_checked ctx input inputBound left right hl hr
  have lower : 16 ≤ finiteBudget ctx := by
    have peak := Nat.le_max_right (tailBudget ctx) (SchoofPointDoubleWork.doubleBudget ctx+1)
    have small : 16 ≤ SchoofPointDoubleWork.doubleBudget ctx := by
      unfold SchoofPointDoubleWork.doubleBudget SchoofPointDoubleWork.finiteBudget SchoofPointDoubleWork.bodyBudget
      omega
    unfold finiteBudget choiceBudget
    omega
  have afterRight := query_then_checked ctx right.z hr.2.2 4 (finiteBudget ctx)
    (fun flag => if flag then returnRun left 16 else finiteAdd ctx input left right)
    (fun flag => if flag then .ok left else finiteReference ctx input left right) (GoodPoint p height width)
    (fun flag _ => by
      cases flag with
      | false =>
          exact full
      | true =>
          exact checked_weaken ctx 0 16 4 (finiteBudget ctx) _ _ (GoodPoint p height width)
            (return_checked ctx left 16 (GoodPoint p height width) hl) (by omega) lower)
  have joined := query_then_checked ctx left.z hl.2.2 5 (finiteBudget ctx+1)
    (fun flag => if flag then returnRun right 16 else
      SchoofReachedWork.bind (query ctx right.z) (fun flag => if flag then returnRun left 16 else finiteAdd ctx input left right))
    (fun flag => if flag then .ok right else
      (optionResult right.z (uncached ctx right.z)).bind (fun flag => if flag then .ok left else finiteReference ctx input left right))
    (GoodPoint p height width) (fun flag _ => by
      cases flag with
      | false =>
          simpa only [Bool.false_eq_true,↓reduceIte,Nat.zero_add] using afterRight
      | true =>
          exact checked_weaken ctx 0 16 5 (finiteBudget ctx+1) _ _ (GoodPoint p height width)
            (return_checked ctx right 16 (GoodPoint p height width) hr) (by omega) (by omega))
  rw [finite_reference_source] at joined
  simpa only [addHost,addReference,add_result,manual_check,SchoofPointDoubleWork.doubleReference,
    infinite,SchoofPointDoubleWork.infinite,addBudget,Nat.zero_add,Nat.add_assoc] using joined

theorem add_split_query (ctx : Context p height width) (input : List Int) (left right : Point) (value : Value)
    (failed : addReference ctx input left right=.error value) : uncached ctx value=none :=
  failed_query (manualArithmetic ctx)
    (SchoofIntegerExceptions.addHost (manualArithmetic ctx) (SchoofPointDoubleWork.coefficient ctx input) left right)
    value failed

end Cryptopals.SchoofPointAdditionWork
