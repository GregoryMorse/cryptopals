import SchoofPointBranchRules
import SchoofPointExceptionValues

set_option autoImplicit false

/-! Complete projective equality. Both initial z queries are executed
before the infinity decision; a split in the second query is retained even
if the first query reported infinity. Coordinate work stops at its actual
x/y branch, with no successful comparison assumed. -/
namespace Cryptopals.SchoofPointEqualityWork

open SchoofSignedProductWork SchoofUnitCacheLookupWork
open SchoofPointRuntime SchoofReachedWork SchoofPointRegisters SchoofPointSchedules
open SchoofPointScheduleBounds SchoofPointBranchRules SchoofPointExceptionValues

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def coordinateCompare (ctx : Context p height width) (registers : Registers) : Run Runtime Value Bool :=
  SchoofReachedWork.bind (run ctx [] sameX registers) (fun next =>
    SchoofReachedWork.bind (query ctx (next 14)) (fun equalX =>
      if equalX then probe ctx [] sameY next 19 else returnRun false 4))

noncomputable def coordinateReference (ctx : Context p height width) (registers : Registers) : Except Value Bool :=
  let next := reference ctx [] sameX registers
  (optionResult (next 14) (uncached ctx (next 14))).bind (fun equalX =>
    if equalX then
      let y := reference ctx [] sameY next 19
      optionResult y (uncached ctx y)
    else .ok false)

def coordinateBudget (ctx : Context p height width) : Nat :=
  budget ctx sameX+budget ctx sameY+3

theorem coordinate_checked (ctx : Context p height width) (registers : Registers)
    (good : GoodRegisters p height width registers) :
    Checked ctx 2 (coordinateBudget ctx) (coordinateCompare ctx registers)
      (coordinateReference ctx registers) (fun _ => True) := by
  have emptyBound : Bounded height width [] := (zero_good p height width).2.1
  let next := reference ctx [] sameX registers
  have yWork : 4 ≤ budget ctx sameY+1 := by rw [same_y_budget]; omega
  have later : GoodRegisters p height width next →
      Checked ctx 2 (budget ctx sameY+2)
        (SchoofReachedWork.bind (query ctx (next 14)) (fun equalX =>
          if equalX then probe ctx [] sameY next 19 else returnRun false 4))
        (coordinateReference ctx registers) (fun _ => True) := by
    intro nextGood
    have joined := query_then_checked ctx (next 14) (nextGood 14) 1 (budget ctx sameY+1)
      (fun equalX => if equalX then probe ctx [] sameY next 19 else returnRun false 4)
      (fun equalX => if equalX then
        optionResult (reference ctx [] sameY next 19) (uncached ctx (reference ctx [] sameY next 19))
        else .ok false)
      (fun _ => True) (fun flag _ => by
        cases flag with
        | true => exact probe_checked ctx [] emptyBound sameY next nextGood 19
        | false =>
            exact checked_weaken ctx 0 4 1 (budget ctx sameY+1) (returnRun false 4) (.ok false)
              (fun _ => True) (return_checked ctx false 4 (fun _ => True) trivial) (by omega) yWork)
    simpa only [coordinateReference,Nat.zero_add,Nat.add_assoc] using joined
  have joined := checked_bind_known ctx 0 (budget ctx sameX) 2 (budget ctx sameY+2)
    (run ctx [] sameX registers)
    (fun next => SchoofReachedWork.bind (query ctx (next 14)) (fun equalX =>
      if equalX then probe ctx [] sameY next 19 else returnRun false 4))
    next (coordinateReference ctx registers) (GoodRegisters p height width) (fun _ => True)
    (run_checked ctx [] emptyBound sameX registers good) later
  have sum : budget ctx sameX+(budget ctx sameY+2)+1=coordinateBudget ctx := by unfold coordinateBudget; omega
  simpa only [coordinateCompare,Nat.zero_add,sum] using joined

theorem coordinate_reference_source (ctx : Context p height width) (left right : Point) :
    coordinateReference ctx (seed left right)=
      (checkValue (manualArithmetic ctx) (SchoofIntegerProjective.crossX (manualArithmetic ctx) right left)).bind
        (fun equalX => if equalX then
          checkValue (manualArithmetic ctx) (SchoofIntegerProjective.crossY (manualArithmetic ctx) right left)
          else .ok false) := by
  have xMeaning := same_x_reference ctx [] (seed left right)
  have yMeaning := same_y_reference ctx [] (seed left right)
  rw [seed_right,seed_left] at xMeaning yMeaning
  change reference ctx [] sameY (reference ctx [] sameX (seed left right)) 19=
    SchoofIntegerProjective.crossY (manualArithmetic ctx) right left at yMeaning
  dsimp only [coordinateReference]
  rw [xMeaning,yMeaning]
  simp only [manual_check]

noncomputable def samePoint (ctx : Context p height width) (left right : Point) : Run Runtime Value Bool :=
  SchoofReachedWork.bind (query ctx left.z) (fun leftZero =>
    SchoofReachedWork.bind (query ctx right.z) (fun rightZero =>
      if leftZero then returnRun rightZero 4 else if rightZero then returnRun false 4
      else coordinateCompare ctx (seed left right)))

noncomputable def sameReference (ctx : Context p height width) (left right : Point) : Except Value Bool :=
  toExcept (SchoofIntegerExceptions.samePoint (manualArithmetic ctx) left right)

def sameBudget (ctx : Context p height width) : Nat := coordinateBudget ctx+2

theorem same_checked (ctx : Context p height width) (left right : Point)
    (hl : GoodPoint p height width left) (hr : GoodPoint p height width right) :
    Checked ctx 4 (sameBudget ctx) (samePoint ctx left right) (sameReference ctx left right) (fun _ => True) := by
  have full := coordinate_checked ctx (seed left right) (seed_good left right hl hr)
  have xReference := coordinate_reference_source ctx left right
  have small : 4 ≤ coordinateBudget ctx := by
    unfold coordinateBudget
    rw [same_x_budget,same_y_budget]
    omega
  have last : ∀ leftZero rightZero : Bool,
      Checked ctx 2 (coordinateBudget ctx)
        (if leftZero then returnRun rightZero 4 else if rightZero then returnRun false 4
          else coordinateCompare ctx (seed left right))
        (if leftZero then .ok rightZero else if rightZero then .ok false
          else coordinateReference ctx (seed left right)) (fun _ => True) := by
    intro leftZero rightZero
    cases leftZero <;> cases rightZero
    · exact full
    · exact checked_weaken ctx 0 4 2 (coordinateBudget ctx) (returnRun false 4) (.ok false)
        (fun _ => True) (return_checked ctx false 4 (fun _ => True) trivial) (by omega) small
    · exact checked_weaken ctx 0 4 2 (coordinateBudget ctx) (returnRun false 4) (.ok false)
        (fun _ => True) (return_checked ctx false 4 (fun _ => True) trivial) (by omega) small
    · exact checked_weaken ctx 0 4 2 (coordinateBudget ctx) (returnRun true 4) (.ok true)
        (fun _ => True) (return_checked ctx true 4 (fun _ => True) trivial) (by omega) small
  have afterRight : ∀ leftZero : Bool,
      Checked ctx 3 (coordinateBudget ctx+1)
        (SchoofReachedWork.bind (query ctx right.z) (fun rightZero =>
          if leftZero then returnRun rightZero 4 else if rightZero then returnRun false 4
          else coordinateCompare ctx (seed left right)))
        ((optionResult right.z (uncached ctx right.z)).bind (fun rightZero =>
          if leftZero then .ok rightZero else if rightZero then .ok false
          else coordinateReference ctx (seed left right))) (fun _ => True) := by
    intro leftZero
    have joined := query_then_checked ctx right.z hr.2.2 2 (coordinateBudget ctx)
      (fun rightZero => if leftZero then returnRun rightZero 4 else if rightZero then returnRun false 4
        else coordinateCompare ctx (seed left right))
      (fun rightZero => if leftZero then .ok rightZero else if rightZero then .ok false
        else coordinateReference ctx (seed left right)) (fun _ => True)
      (fun rightZero _ => last leftZero rightZero)
    simpa only [Nat.zero_add] using joined
  have joined := query_then_checked ctx left.z hl.2.2 3 (coordinateBudget ctx+1)
    (fun leftZero => SchoofReachedWork.bind (query ctx right.z) (fun rightZero =>
      if leftZero then returnRun rightZero 4 else if rightZero then returnRun false 4
      else coordinateCompare ctx (seed left right)))
    (fun leftZero => (optionResult right.z (uncached ctx right.z)).bind (fun rightZero =>
      if leftZero then .ok rightZero else if rightZero then .ok false
      else coordinateReference ctx (seed left right))) (fun _ => True) (fun leftZero _ => afterRight leftZero)
  rw [xReference] at joined
  simpa only [samePoint,sameReference,same_result,manual_check,
    sameBudget,Nat.zero_add,Nat.add_assoc] using joined

theorem same_split_query (ctx : Context p height width) (left right : Point) (value : Value)
    (failed : sameReference ctx left right=.error value) : uncached ctx value=none :=
  failed_query (manualArithmetic ctx) (SchoofIntegerExceptions.samePoint (manualArithmetic ctx) left right) value failed

end Cryptopals.SchoofPointEqualityWork
