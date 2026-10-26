import SchoofPointAdditionWork

set_option autoImplicit false

/-! Python's complete component addition. A nonzero h reply causes the
base method to repeat its front arithmetic and literal guards. The repeated
h=false branch is derived from exact array erasure; its unreachable dynamic
double branch remains present in the executable report. -/
namespace Cryptopals.SchoofPointPythonAdditionWork

open SchoofSignedProductWork SchoofUnitCacheLookupWork
open SchoofPointRuntime SchoofReachedWork SchoofPointRegisters SchoofPointSchedules
open SchoofPointScheduleBounds SchoofPointBranchRules SchoofPointExceptionValues SchoofPointFieldLaws

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def infinite (ctx : Context p height width) : Point := SchoofPointDoubleWork.infinite ctx

noncomputable def distinct (ctx : Context p height width) (left right : Point) : Point :=
  SchoofIntegerProjective.addDistinctFormula (manualArithmetic ctx) left right

noncomputable def hValue (ctx : Context p height width) (left right : Point) : Value :=
  SchoofIntegerProjective.crossX (manualArithmetic ctx) left right

noncomputable def baseAfter (ctx : Context p height width) (input : List Int) (left : Point)
    (registers : Registers) : Run Runtime Value Point :=
  literalGuard (registers 18)
    (literalGuard (registers 19) (SchoofPointDoubleWork.doubleHost ctx input left) (returnRun (infinite ctx) 16))
    (SchoofPointAdditionWork.tailPoint ctx input registers)

theorem base_after_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left : Point) (registers : Registers)
    (good : GoodRegisters p height width registers) (hNonzero : registers 18≠([],[])) :
    Checked ctx 0 ((equalityBudget height width+2)+SchoofPointAdditionWork.tailBudget ctx+1)
      (baseAfter ctx input left registers) (.ok (SchoofPointAdditionWork.tailReference ctx input registers))
      (GoodPoint p height width) :=
  literal_guard_false_checked ctx (registers 18) (good 18) hNonzero
    0 (SchoofPointAdditionWork.tailBudget ctx)
    (literalGuard (registers 19) (SchoofPointDoubleWork.doubleHost ctx input left) (returnRun (infinite ctx) 16))
    (SchoofPointAdditionWork.tailPoint ctx input registers)
    (.ok (SchoofPointAdditionWork.tailReference ctx input registers)) (GoodPoint p height width)
    (SchoofPointAdditionWork.tail_checked ctx input inputBound registers good)

noncomputable def baseFinite (ctx : Context p height width) (input : List Int) (left right : Point) : Run Runtime Value Point :=
  SchoofReachedWork.bind (run ctx input csharpFront (seed left right)) (baseAfter ctx input left)

def baseFiniteBudget (ctx : Context p height width) : Nat :=
  budget ctx csharpFront+SchoofPointAdditionWork.tailBudget ctx+equalityBudget height width+4

theorem base_finite_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right)
    (hNonzero : hValue ctx left right≠([],[])) :
    Checked ctx 0 (baseFiniteBudget ctx) (baseFinite ctx input left right) (.ok (distinct ctx left right))
      (GoodPoint p height width) := by
  have hMeaning := csharp_h_reference ctx input (seed left right)
  have tailMeaning := distinct_reference ctx input (seed left right)
  rw [seed_left,seed_right] at hMeaning tailMeaning
  change SchoofPointAdditionWork.tailReference ctx input (reference ctx input csharpFront (seed left right))=
    distinct ctx left right at tailMeaning
  have joined := checked_bind_known ctx 0 (budget ctx csharpFront) 0
    ((equalityBudget height width+2)+SchoofPointAdditionWork.tailBudget ctx+1)
    (run ctx input csharpFront (seed left right)) (baseAfter ctx input left)
    (reference ctx input csharpFront (seed left right)) (.ok (distinct ctx left right))
    (GoodRegisters p height width) (GoodPoint p height width)
    (run_checked ctx input inputBound csharpFront (seed left right) (seed_good left right hl hr))
    (fun knownGood => by
      have actualNonzero : reference ctx input csharpFront (seed left right) 18≠([],[]) := by
        rw [hMeaning]
        exact hNonzero
      have actual := base_after_checked ctx input inputBound left _ knownGood actualNonzero
      rwa [tailMeaning] at actual)
  have sum : budget ctx csharpFront+((equalityBudget height width+2)+SchoofPointAdditionWork.tailBudget ctx+1)+1=
      baseFiniteBudget ctx := by unfold baseFiniteBudget; omega
  simpa only [baseFinite,Nat.add_zero,sum] using joined

noncomputable def baseAdd (ctx : Context p height width) (input : List Int) (left right : Point) : Run Runtime Value Point :=
  literalGuard left.z (returnRun right 16)
    (literalGuard right.z (returnRun left 16) (baseFinite ctx input left right))

def baseBudget (ctx : Context p height width) : Nat :=
  baseFiniteBudget ctx+2*equalityBudget height width+6

theorem base_add_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right)
    (leftNonzero : left.z≠([],[])) (rightNonzero : right.z≠([],[])) (hNonzero : hValue ctx left right≠([],[])) :
    Checked ctx 0 (baseBudget ctx) (baseAdd ctx input left right) (.ok (distinct ctx left right))
      (GoodPoint p height width) := by
  have inner := literal_guard_false_checked ctx right.z hr.2.2 rightNonzero 0 (baseFiniteBudget ctx)
    (returnRun left 16) (baseFinite ctx input left right) (.ok (distinct ctx left right)) (GoodPoint p height width)
    (base_finite_checked ctx input inputBound left right hl hr hNonzero)
  have outer := literal_guard_false_checked ctx left.z hl.2.2 leftNonzero 0
    ((equalityBudget height width+2)+baseFiniteBudget ctx+1) (returnRun right 16)
    (literalGuard right.z (returnRun left 16) (baseFinite ctx input left right)) (.ok (distinct ctx left right))
    (GoodPoint p height width) inner
  have sum : (equalityBudget height width+2)+((equalityBudget height width+2)+baseFiniteBudget ctx+1)+1=
      baseBudget ctx := by unfold baseBudget; omega
  simpa only [baseAdd,sum] using outer

noncomputable def rPath (ctx : Context p height width) (input : List Int) (left : Point)
    (registers : Registers) : Run Runtime Value Point :=
  SchoofReachedWork.bind (run ctx input pythonR registers) (fun next =>
    SchoofReachedWork.bind (query ctx (next 19)) (fun rZero =>
      if rZero then SchoofPointDoubleWork.doubleHost ctx input left else returnRun (infinite ctx) 16))

noncomputable def rReference (ctx : Context p height width) (input : List Int) (left : Point)
    (registers : Registers) : Except Value Point :=
  let r := reference ctx input pythonR registers 19
  (optionResult r (uncached ctx r)).bind
    (fun flag => if flag then SchoofPointDoubleWork.doubleReference ctx input left else .ok (infinite ctx))

def rBudget (ctx : Context p height width) : Nat :=
  budget ctx pythonR+SchoofPointDoubleWork.doubleBudget ctx+2

theorem r_path_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left : Point) (hl : GoodPoint p height width left)
    (registers : Registers) (good : GoodRegisters p height width registers) :
    Checked ctx 3 (rBudget ctx) (rPath ctx input left registers) (rReference ctx input left registers)
      (GoodPoint p height width) := by
  have small : 16 ≤ SchoofPointDoubleWork.doubleBudget ctx := by
    unfold SchoofPointDoubleWork.doubleBudget SchoofPointDoubleWork.finiteBudget SchoofPointDoubleWork.bodyBudget
    omega
  have later : ∀ next, GoodRegisters p height width next →
      Checked ctx 3 (SchoofPointDoubleWork.doubleBudget ctx+1)
        (SchoofReachedWork.bind (query ctx (next 19)) (fun rZero =>
          if rZero then SchoofPointDoubleWork.doubleHost ctx input left else returnRun (infinite ctx) 16))
        ((optionResult (next 19) (uncached ctx (next 19))).bind
          (fun flag => if flag then SchoofPointDoubleWork.doubleReference ctx input left else .ok (infinite ctx)))
        (GoodPoint p height width) := by
    intro next nextGood
    have joined := query_then_checked ctx (next 19) (nextGood 19) 2 (SchoofPointDoubleWork.doubleBudget ctx)
      (fun flag => if flag then SchoofPointDoubleWork.doubleHost ctx input left else returnRun (infinite ctx) 16)
      (fun flag => if flag then SchoofPointDoubleWork.doubleReference ctx input left else .ok (infinite ctx))
      (GoodPoint p height width) (fun flag _ => by
        cases flag with
        | true =>
            exact SchoofPointDoubleWork.double_checked ctx input inputBound left hl
        | false =>
            exact checked_weaken ctx 0 16 2 (SchoofPointDoubleWork.doubleBudget ctx) _ _
              (GoodPoint p height width) (return_checked ctx (infinite ctx) 16 (GoodPoint p height width) (infinity_good ctx))
              (by omega) small)
    simpa only [Nat.zero_add] using joined
  have joined := checked_bind_known ctx 0 (budget ctx pythonR) 3 (SchoofPointDoubleWork.doubleBudget ctx+1)
    (run ctx input pythonR registers)
    (fun next => SchoofReachedWork.bind (query ctx (next 19)) (fun flag =>
      if flag then SchoofPointDoubleWork.doubleHost ctx input left else returnRun (infinite ctx) 16))
    (reference ctx input pythonR registers) (rReference ctx input left registers)
    (GoodRegisters p height width) (GoodPoint p height width)
    (run_checked ctx input inputBound pythonR registers good) (fun nextGood => later _ nextGood)
  simpa only [rPath,rReference,rBudget,Nat.zero_add,Nat.add_assoc] using joined

def choiceBudget (ctx : Context p height width) : Nat := max (baseBudget ctx) (rBudget ctx)

noncomputable def afterH (ctx : Context p height width) (input : List Int) (left right : Point)
    (registers : Registers) : Run Runtime Value Point :=
  SchoofReachedWork.bind (query ctx (registers 14)) (fun hZero =>
    if hZero then rPath ctx input left registers else baseAdd ctx input left right)

noncomputable def afterReference (ctx : Context p height width) (input : List Int) (left right : Point)
    (registers : Registers) : Except Value Point :=
  (optionResult (registers 14) (uncached ctx (registers 14))).bind
    (fun flag => if flag then rReference ctx input left registers else .ok (distinct ctx left right))

theorem after_h_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right)
    (leftNonzero : left.z≠([],[])) (rightNonzero : right.z≠([],[]))
    (registers : Registers) (good : GoodRegisters p height width registers)
    (hMeaning : registers 14=hValue ctx left right) :
    Checked ctx 4 (choiceBudget ctx+1) (afterH ctx input left right registers)
      (afterReference ctx input left right registers) (GoodPoint p height width) := by
  have joined := query_then_checked ctx (registers 14) (good 14) 3 (choiceBudget ctx)
    (fun flag => if flag then rPath ctx input left registers else baseAdd ctx input left right)
    (fun flag => if flag then rReference ctx input left registers else .ok (distinct ctx left right))
    (GoodPoint p height width) (fun flag selected => by
      cases flag with
      | true =>
          simp only [↓reduceIte]
          exact checked_weaken ctx 3 (rBudget ctx) 3 (choiceBudget ctx) _ _ (GoodPoint p height width)
            (r_path_checked ctx input inputBound left hl registers good) le_rfl (Nat.le_max_right (baseBudget ctx) (rBudget ctx))
      | false =>
          simp only [Bool.false_eq_true,↓reduceIte]
          have nonzero := uncached_false_nonzero ctx (registers 14) selected
          rw [hMeaning] at nonzero
          exact checked_weaken ctx 0 (baseBudget ctx) 3 (choiceBudget ctx) _ _ (GoodPoint p height width)
            (base_add_checked ctx input inputBound left right hl hr leftNonzero rightNonzero nonzero)
            (by omega) (Nat.le_max_left (baseBudget ctx) (rBudget ctx)))
  simpa only [afterH,afterReference,Nat.zero_add] using joined

noncomputable def finiteAdd (ctx : Context p height width) (input : List Int) (left right : Point) : Run Runtime Value Point :=
  SchoofReachedWork.bind (run ctx input pythonH (seed left right)) (afterH ctx input left right)

noncomputable def finiteReference (ctx : Context p height width) (input : List Int) (left right : Point) : Except Value Point :=
  afterReference ctx input left right (reference ctx input pythonH (seed left right))

def finiteBudget (ctx : Context p height width) : Nat := budget ctx pythonH+choiceBudget ctx+2

theorem finite_add_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right)
    (leftNonzero : left.z≠([],[])) (rightNonzero : right.z≠([],[])) :
    Checked ctx 4 (finiteBudget ctx) (finiteAdd ctx input left right) (finiteReference ctx input left right)
      (GoodPoint p height width) := by
  have hMeaning := python_h_reference ctx input (seed left right)
  rw [seed_left,seed_right] at hMeaning
  have joined := checked_bind_known ctx 0 (budget ctx pythonH) 4 (choiceBudget ctx+1)
    (run ctx input pythonH (seed left right)) (afterH ctx input left right)
    (reference ctx input pythonH (seed left right)) (finiteReference ctx input left right)
    (GoodRegisters p height width) (GoodPoint p height width)
    (run_checked ctx input inputBound pythonH (seed left right) (seed_good left right hl hr))
    (fun knownGood => after_h_checked ctx input inputBound left right hl hr leftNonzero rightNonzero _ knownGood hMeaning)
  simpa only [finiteAdd,finiteBudget,Nat.zero_add,Nat.add_assoc] using joined

theorem finite_reference_source (ctx : Context p height width) (input : List Int) (left right : Point) :
    finiteReference ctx input left right=
      (checkValue (manualArithmetic ctx) (SchoofIntegerProjective.crossX (manualArithmetic ctx) left right)).bind
        (fun hZero => if hZero then
          (checkValue (manualArithmetic ctx) (SchoofIntegerProjective.crossY (manualArithmetic ctx) left right)).bind
            (fun rZero => if rZero then SchoofPointDoubleWork.doubleReference ctx input left else .ok (infinite ctx))
          else .ok (distinct ctx left right)) := by
  have hMeaning := python_h_reference ctx input (seed left right)
  have rMeaning := python_r_reference ctx input (seed left right)
  rw [seed_left,seed_right] at hMeaning rMeaning
  change reference ctx input pythonR (reference ctx input pythonH (seed left right)) 19=
    SchoofIntegerProjective.crossY (manualArithmetic ctx) left right at rMeaning
  dsimp only [finiteReference,afterReference,rReference]
  rw [hMeaning,rMeaning]
  simp only [manual_check]

noncomputable def addHost (ctx : Context p height width) (input : List Int) (left right : Point) : Run Runtime Value Point :=
  SchoofReachedWork.bind (query ctx left.z) (fun leftZero =>
    if leftZero then returnRun right 16 else
      SchoofReachedWork.bind (query ctx right.z) (fun rightZero =>
        if rightZero then returnRun left 16 else finiteAdd ctx input left right))

def addBudget (ctx : Context p height width) : Nat := finiteBudget ctx+2

theorem add_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right) :
    Checked ctx 6 (addBudget ctx) (addHost ctx input left right) (SchoofPointAdditionWork.addReference ctx input left right)
      (GoodPoint p height width) := by
  have lower : 16 ≤ finiteBudget ctx := by
    have peak := Nat.le_max_right (baseBudget ctx) (rBudget ctx)
    have small : 16 ≤ SchoofPointDoubleWork.doubleBudget ctx := by
      unfold SchoofPointDoubleWork.doubleBudget SchoofPointDoubleWork.finiteBudget SchoofPointDoubleWork.bodyBudget
      omega
    unfold finiteBudget choiceBudget rBudget
    omega
  have afterRight : ∀ leftReply : Bool, uncached ctx left.z=some leftReply →
      Checked ctx 5 (finiteBudget ctx+1)
        (if leftReply then returnRun right 16 else
          SchoofReachedWork.bind (query ctx right.z) (fun flag =>
            if flag then returnRun left 16 else finiteAdd ctx input left right))
        (if leftReply then .ok right else
          (optionResult right.z (uncached ctx right.z)).bind (fun flag =>
            if flag then .ok left else finiteReference ctx input left right))
        (GoodPoint p height width) := by
    intro leftReply selectedLeft
    cases leftReply with
    | true =>
        exact checked_weaken ctx 0 16 5 (finiteBudget ctx+1) _ _ (GoodPoint p height width)
          (return_checked ctx right 16 (GoodPoint p height width) hr) (by omega) (by omega)
    | false =>
        have leftNonzero := uncached_false_nonzero ctx left.z selectedLeft
        have joined := query_then_checked ctx right.z hr.2.2 4 (finiteBudget ctx)
          (fun flag => if flag then returnRun left 16 else finiteAdd ctx input left right)
          (fun flag => if flag then .ok left else finiteReference ctx input left right)
          (GoodPoint p height width) (fun flag selectedRight => by
            cases flag with
            | true =>
                exact checked_weaken ctx 0 16 4 (finiteBudget ctx) _ _ (GoodPoint p height width)
                  (return_checked ctx left 16 (GoodPoint p height width) hl) (by omega) lower
            | false =>
                exact finite_add_checked ctx input inputBound left right hl hr leftNonzero
                  (uncached_false_nonzero ctx right.z selectedRight))
        simpa only [Bool.false_eq_true,↓reduceIte,Nat.zero_add] using joined
  have joined := query_then_checked ctx left.z hl.2.2 5 (finiteBudget ctx+1)
    (fun flag => if flag then returnRun right 16 else
      SchoofReachedWork.bind (query ctx right.z) (fun flag => if flag then returnRun left 16 else finiteAdd ctx input left right))
    (fun flag => if flag then .ok right else
      (optionResult right.z (uncached ctx right.z)).bind (fun flag => if flag then .ok left else finiteReference ctx input left right))
    (GoodPoint p height width) afterRight
  rw [finite_reference_source] at joined
  simpa only [addHost,SchoofPointAdditionWork.addReference,add_result,manual_check,
    SchoofPointDoubleWork.doubleReference,infinite,SchoofPointAdditionWork.infinite,SchoofPointDoubleWork.infinite,
    distinct,addBudget,Nat.zero_add,Nat.add_assoc] using joined

end Cryptopals.SchoofPointPythonAdditionWork
