import SchoofPointHostWork
import Mathlib.Data.Nat.Size

set_option autoImplicit false

/-! Complete nonnegative binary scalar loops. The final unused base
doubling is executed. Tests precede the guarded work; a shift is charged
only after both point calls return. Failed calls retain all reached state
and work. These are elementary-work envelopes, not wall-clock bounds. -/
namespace Cryptopals.SchoofPointScalarWork

open SchoofSignedProductWork SchoofUnitCacheLookupWork
open SchoofPointRuntime SchoofReachedWork SchoofPointRegisters
open SchoofPointBranchRules SchoofPointExceptionValues
open SchoofPointScheduleBounds SchoofPointSchedules

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

def charge {A : Type} (fee : Nat) (next : Run Runtime Value A) : Run Runtime Value A :=
  bind (returnRun () fee) (fun _ => next)

theorem charge_checked {A : Type} (ctx : Context p height width) (fee q c : Nat)
    (next : Run Runtime Value A) (reference : Except Value A) (post : A → Prop)
    (checked : Checked ctx q c next reference post) :
    Checked ctx q (fee+c+1) (charge fee next) reference post := by
  have joined := checked_bind_known ctx 0 fee q c (returnRun () fee) (fun _ => next)
    () reference (fun _ => True) post (return_checked ctx () fee (fun _ => True) trivial)
    (fun _ => checked)
  simpa only [charge,Nat.zero_add] using joined

theorem charge_report {A : Type} (fee : Nat) (next : Run Runtime Value A) (state : Runtime) :
    charge fee next state=⟨(next state).result,(next state).state,fee+(next state).cost+1⟩ := rfl

def testFee (scalar : Nat) : Nat := Nat.size scalar+2
def shiftFee (scalar : Nat) : Nat := Nat.size scalar+2

noncomputable def scaleLoop (ctx : Context p height width) (input : List Int)
    (scalar : Nat) (acc base : Point) : Run Runtime Value Point :=
  charge (testFee scalar) (if scalar=0 then returnRun acc 16 else
    charge 3 (bind (if scalar%2=1 then SchoofPointHostWork.addHost ctx input acc base else returnRun acc 0)
      (fun nextAcc => bind (SchoofPointDoubleWork.doubleHost ctx input base)
        (fun nextBase => charge (shiftFee scalar) (scaleLoop ctx input (scalar/2) nextAcc nextBase)))))
termination_by scalar
decreasing_by omega

noncomputable def loopReference (ctx : Context p height width) (input : List Int)
    (scalar : Nat) (acc base : Point) : Except Value Point :=
  toExcept (SchoofIntegerExceptions.scaleLoop (manualArithmetic ctx)
    (SchoofPointDoubleWork.coefficient ctx input) scalar acc base)

theorem reference_step (ctx : Context p height width) (input : List Int)
    (scalar : Nat) (acc base : Point) :
    loopReference ctx input scalar acc base=
      if scalar=0 then .ok acc else
        (if scalar%2=1 then SchoofPointAdditionWork.addReference ctx input acc base else .ok acc).bind
          (fun nextAcc => (SchoofPointDoubleWork.doubleReference ctx input base).bind
            (fun nextBase => loopReference ctx input (scalar/2) nextAcc nextBase)) := by
  rw [loopReference,SchoofIntegerExceptions.scaleLoop]
  split
  · rfl
  · simp only [bind_result,apply_ite,returned]
    rfl

theorem half_size (scalar : Nat) (nonzero : scalar≠0) :
    Nat.size (scalar/2)+1=Nat.size scalar := by
  have bitNonzero : Nat.bit (Nat.bodd scalar) (Nat.div2 scalar)≠0 := by
    simpa only [Nat.bit_bodd_div2] using nonzero
  have size := Nat.size_bit bitNonzero
  rw [Nat.bit_bodd_div2] at size
  simpa only [Nat.div2_val,Nat.succ_eq_add_one] using size.symm

def loopBudget (ctx : Context p height width) (scalar : Nat) : Nat :=
  19+Nat.size scalar*(SchoofPointHostWork.addBudget ctx+
    SchoofPointDoubleWork.doubleBudget ctx+2*Nat.size scalar+12)

omit [Fact (Nat.Prime p)] in
theorem budget_step (ctx : Context p height width) (scalar : Nat) (nonzero : scalar≠0) :
    testFee scalar+(3+(SchoofPointHostWork.addBudget ctx+
      (SchoofPointDoubleWork.doubleBudget ctx+(shiftFee scalar+loopBudget ctx (scalar/2)+1)+1)+1)+1)+1
        ≤ loopBudget ctx scalar := by
  have size := half_size scalar nonzero
  unfold testFee shiftFee loopBudget
  nlinarith

theorem loop_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (scalar : Nat) (acc base : Point)
    (accGood : GoodPoint p height width acc) (baseGood : GoodPoint p height width base) :
    Checked ctx (8*Nat.size scalar) (loopBudget ctx scalar) (scaleLoop ctx input scalar acc base)
      (loopReference ctx input scalar acc base) (GoodPoint p height width) := by
  induction scalar using Nat.strong_induction_on generalizing acc base with
  | h scalar ih =>
    by_cases empty : scalar=0
    · subst scalar
      have done := charge_checked ctx (testFee 0) 0 16 (returnRun acc 16) (.ok acc)
        (GoodPoint p height width) (return_checked ctx acc 16 (GoodPoint p height width) accGood)
      simpa only [scaleLoop,reference_step,↓reduceIte,testFee,loopBudget,Nat.size_zero,
        Nat.zero_mul,Nat.mul_zero,Nat.add_zero] using done
    · have addBound : Checked ctx 6 (SchoofPointHostWork.addBudget ctx)
          (if scalar%2=1 then SchoofPointHostWork.addHost ctx input acc base else returnRun acc 0)
          (if scalar%2=1 then SchoofPointAdditionWork.addReference ctx input acc base else .ok acc)
          (GoodPoint p height width) := by
        split
        · exact SchoofPointHostWork.add_checked ctx input inputBound acc base accGood baseGood
        · exact checked_weaken ctx 0 0 6 (SchoofPointHostWork.addBudget ctx) (returnRun acc 0)
            (.ok acc) (GoodPoint p height width)
            (return_checked ctx acc 0 (GoodPoint p height width) accGood) (by omega) (by omega)
      have afterDouble : ∀ nextAcc, GoodPoint p height width nextAcc →
          Checked ctx (2+8*Nat.size (scalar/2))
            (SchoofPointDoubleWork.doubleBudget ctx+(shiftFee scalar+loopBudget ctx (scalar/2)+1)+1)
            (bind (SchoofPointDoubleWork.doubleHost ctx input base)
              (fun nextBase => charge (shiftFee scalar) (scaleLoop ctx input (scalar/2) nextAcc nextBase)))
            ((SchoofPointDoubleWork.doubleReference ctx input base).bind
              (fun nextBase => loopReference ctx input (scalar/2) nextAcc nextBase))
            (GoodPoint p height width) := by
        intro nextAcc nextGood
        exact checked_bind ctx 2 (SchoofPointDoubleWork.doubleBudget ctx) (8*Nat.size (scalar/2))
          (shiftFee scalar+loopBudget ctx (scalar/2)+1)
          (SchoofPointDoubleWork.doubleHost ctx input base)
          (fun nextBase => charge (shiftFee scalar) (scaleLoop ctx input (scalar/2) nextAcc nextBase))
          (SchoofPointDoubleWork.doubleReference ctx input base)
          (fun nextBase => loopReference ctx input (scalar/2) nextAcc nextBase)
          (GoodPoint p height width) (GoodPoint p height width)
          (SchoofPointDoubleWork.double_checked ctx input inputBound base baseGood)
          (fun nextBase good => charge_checked ctx (shiftFee scalar) (8*Nat.size (scalar/2))
            (loopBudget ctx (scalar/2)) (scaleLoop ctx input (scalar/2) nextAcc nextBase)
            (loopReference ctx input (scalar/2) nextAcc nextBase) (GoodPoint p height width)
            (ih (scalar/2) (by omega) nextAcc nextBase nextGood good))
      have joined := checked_bind ctx 6 (SchoofPointHostWork.addBudget ctx)
        (2+8*Nat.size (scalar/2))
        (SchoofPointDoubleWork.doubleBudget ctx+(shiftFee scalar+loopBudget ctx (scalar/2)+1)+1)
        _ _ _ _ (GoodPoint p height width) (GoodPoint p height width) addBound afterDouble
      have bitCharge := charge_checked ctx 3 _ _ _ _ _ joined
      have testCharge := charge_checked ctx (testFee scalar) _ _ _ _ _ bitCharge
      have referenceEq := reference_step ctx input scalar acc base
      rw [ite_eq_right empty] at referenceEq
      rw [← referenceEq] at testCharge
      have size := half_size scalar empty
      have queryOrder : 6+(2+8*Nat.size (scalar/2))≤8*Nat.size scalar := by omega
      have widened := checked_weaken ctx _ _ (8*Nat.size scalar) (loopBudget ctx scalar)
        _ _ _ testCharge queryOrder (budget_step ctx scalar empty)
      rw [scaleLoop,ite_eq_right empty]
      exact widened

noncomputable def scalePoint (ctx : Context p height width) (input : List Int)
    (scalar : Nat) (base : Point) : Run Runtime Value Point :=
  bind (returnRun (SchoofPointDoubleWork.infinite ctx) 16)
    (fun acc => scaleLoop ctx input scalar acc base)

def scaleBudget (ctx : Context p height width) (scalar : Nat) : Nat := 16+loopBudget ctx scalar+1

noncomputable def scaleReference (ctx : Context p height width) (input : List Int)
    (scalar : Nat) (base : Point) : Except Value Point :=
  toExcept (SchoofIntegerExceptions.scalePoint (manualArithmetic ctx)
    (SchoofPointDoubleWork.coefficient ctx input) scalar base)

theorem scale_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (scalar : Nat) (base : Point)
    (baseGood : GoodPoint p height width base) :
    Checked ctx (8*Nat.size scalar) (scaleBudget ctx scalar) (scalePoint ctx input scalar base)
      (scaleReference ctx input scalar base) (GoodPoint p height width) := by
  have joined := checked_bind_known ctx 0 16 (8*Nat.size scalar) (loopBudget ctx scalar)
    (returnRun (SchoofPointDoubleWork.infinite ctx) 16) (fun acc => scaleLoop ctx input scalar acc base)
    (SchoofPointDoubleWork.infinite ctx) (scaleReference ctx input scalar base)
    (GoodPoint p height width) (GoodPoint p height width)
    (return_checked ctx (SchoofPointDoubleWork.infinite ctx) 16 (GoodPoint p height width) (infinity_good ctx))
    (fun good => loop_checked ctx input inputBound scalar (SchoofPointDoubleWork.infinite ctx) base good baseGood)
  simpa only [scalePoint,scaleBudget,Nat.zero_add] using joined

theorem scale_failed_query (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (scalar : Nat) (base : Point)
    (baseGood : GoodPoint p height width base) (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (scalePoint ctx input scalar base state).result=.error value) : uncached ctx value=none :=
  failed_query (manualArithmetic ctx)
    (SchoofIntegerExceptions.scalePoint (manualArithmetic ctx) (SchoofPointDoubleWork.coefficient ctx input) scalar base)
    value ((scale_checked ctx input inputBound scalar base baseGood state valid).1.symm.trans failed)

end Cryptopals.SchoofPointScalarWork
