import SchoofPointTraceWork

set_option autoImplicit false

/-! The complete trace caller body after its actual point/Frobenius reads.
Remainder work is charged before scalar multiplication. Match-list and
infinity initialization is reached only after the target addition returns.
Selection distinguishes ambiguity from an exact coordinate split. -/
namespace Cryptopals.SchoofPreparedTraceBody

open SchoofSignedProductWork SchoofPointRuntime SchoofPointScheduleBounds
open SchoofPointSchedules SchoofUnitCacheLookupWork SchoofPointBranchRules
open SchoofPointExceptionValues SchoofReachedWork SchoofPointScalarWork
open SchoofCandidateListWork

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

def remainderFee (field ell : Nat) : Nat := SchoofSchoolbookWork.charge field ell+6
def remainderBudget (fieldBits indexBits : Nat) : Nat := (fieldBits+indexBits+1)^2+6

theorem remainder_fee_bound (field ell fieldBits indexBits : Nat)
    (fieldBound : field.size≤fieldBits) (indexBound : ell.size≤ indexBits) :
    remainderFee field ell≤remainderBudget fieldBits indexBits := by
  have work := SchoofSubtractionRowWork.charge_of_sizes field ell fieldBits indexBits
    (by simpa only [Int.natAbs_natCast] using fieldBound) (by simpa only [Int.natAbs_natCast] using indexBound)
  unfold remainderFee remainderBudget
  omega

noncomputable def scan (ctx : Context p height width) (input : List Int) (ell : Nat)
    (target image : Point) : Run Runtime Value Selection :=
  charge 24 (bind (SchoofPointScanWork.scan ctx input ell target image) (SchoofPointTraceWork.selectRun ell))

def scanBudget (ctx : Context p height width) (ell : Nat) : Nat :=
  24+(SchoofPointScanWork.scanBudget ctx ell ell+(Nat.size ell+6)+1)+1

theorem scan_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (ell : Nat) (target image : Point)
    (targetGood : GoodPoint p height width target) (imageGood : GoodPoint p height width image) :
    Checked ctx (SchoofPointScanWork.queries ell) (scanBudget ctx ell) (scan ctx input ell target image)
      (SchoofPointTraceWork.selectionReference (SchoofPointScanWork.matchesReference ctx input target image ell 0
        (SchoofPointDoubleWork.infinite ctx))) (SchoofPointTraceWork.SelectionGood ell) := by
  have joined := checked_bind ctx (SchoofPointScanWork.queries ell) (SchoofPointScanWork.scanBudget ctx ell ell)
    0 (Nat.size ell+6) (SchoofPointScanWork.scan ctx input ell target image) (SchoofPointTraceWork.selectRun ell)
    (SchoofPointScanWork.matchesReference ctx input target image ell 0 (SchoofPointDoubleWork.infinite ctx))
    (fun values => .ok (select values)) (SchoofPointScanWork.ListGood ell) (SchoofPointTraceWork.SelectionGood ell)
    (SchoofPointScanWork.scan_checked ctx input inputBound ell target image targetGood imageGood)
    (fun values good => SchoofPointTraceWork.select_checked ctx ell values good)
  have charged := charge_checked ctx 24 _ _ _ _ _ joined
  simpa only [scan,scanBudget,SchoofPointTraceWork.selectionReference,Nat.add_zero] using charged

noncomputable def run (ctx : Context p height width) (input : List Int) (field ell : Nat)
    (point image second : Point) : Run Runtime Value Selection :=
  charge (remainderFee field ell)
    (bind (SchoofPointScalarWork.scalePoint ctx input (field%ell) point) (fun scaled =>
      bind (SchoofPointHostWork.addHost ctx input second scaled) (fun target => scan ctx input ell target image)))

def budget (ctx : Context p height width) (field ell fieldBits indexBits : Nat) : Nat :=
  remainderBudget fieldBits indexBits+
    (SchoofPointScalarWork.scaleBudget ctx (field%ell)+
      (SchoofPointHostWork.addBudget ctx+scanBudget ctx ell+1)+1)+1

theorem body_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (field ell fieldBits indexBits : Nat)
    (fieldBound : field.size≤fieldBits) (indexBound : ell.size≤ indexBits) (point image second : Point)
    (pointGood : GoodPoint p height width point) (imageGood : GoodPoint p height width image)
    (secondGood : GoodPoint p height width second) :
    Checked ctx (SchoofPointTraceWork.traceQueries field ell) (budget ctx field ell fieldBits indexBits)
      (run ctx input field ell point image second)
      (SchoofPointTraceWork.selectionReference (SchoofPointTraceWork.traceReference ctx input field ell point image second))
      (SchoofPointTraceWork.SelectionGood ell) := by
  have afterScale (scaled : Point) (scaledGood : GoodPoint p height width scaled) :=
    checked_bind ctx 6 (SchoofPointHostWork.addBudget ctx) (SchoofPointScanWork.queries ell) (scanBudget ctx ell)
      (SchoofPointHostWork.addHost ctx input second scaled) (fun target => scan ctx input ell target image)
      (SchoofPointAdditionWork.addReference ctx input second scaled)
      (fun target => SchoofPointTraceWork.selectionReference (SchoofPointScanWork.matchesReference ctx input target image ell 0
        (SchoofPointDoubleWork.infinite ctx))) (GoodPoint p height width) (SchoofPointTraceWork.SelectionGood ell)
      (SchoofPointHostWork.add_checked ctx input inputBound second scaled secondGood scaledGood)
      (fun target good => scan_checked ctx input inputBound ell target image good imageGood)
  have joined := checked_bind ctx (8*Nat.size (field%ell)) (SchoofPointScalarWork.scaleBudget ctx (field%ell))
    (6+SchoofPointScanWork.queries ell) (SchoofPointHostWork.addBudget ctx+scanBudget ctx ell+1)
    (SchoofPointScalarWork.scalePoint ctx input (field%ell) point)
    (fun scaled => bind (SchoofPointHostWork.addHost ctx input second scaled) (fun target => scan ctx input ell target image))
    (SchoofPointScalarWork.scaleReference ctx input (field%ell) point)
    (fun scaled => (SchoofPointAdditionWork.addReference ctx input second scaled).bind
      (fun target => SchoofPointTraceWork.selectionReference (SchoofPointScanWork.matchesReference ctx input target image ell 0
        (SchoofPointDoubleWork.infinite ctx)))) (GoodPoint p height width) (SchoofPointTraceWork.SelectionGood ell)
    (SchoofPointScalarWork.scale_checked ctx input inputBound (field%ell) point pointGood) afterScale
  have charged := charge_checked ctx (remainderFee field ell) _ _ _ _ _ joined
  have widened := checked_weaken ctx _ _ (SchoofPointTraceWork.traceQueries field ell) (budget ctx field ell fieldBits indexBits)
    _ _ _ charged le_rfl (by have fee := remainder_fee_bound field ell fieldBits indexBits fieldBound indexBound; unfold budget; omega)
  have associate {A B C : Type} (answer : Except Value A) (next : A → Except Value B) (later : B → Except Value C) :
      (answer.bind next).bind later=answer.bind (fun value => (next value).bind later) := by cases answer <;> rfl
  simpa only [run,SchoofPointTraceWork.selectionReference,SchoofPointTraceWork.trace_reference_step,associate] using widened

omit [Fact (Nat.Prime p)] in
theorem budget_decomposition (ctx : Context p height width) (field ell fieldBits indexBits : Nat) :
    budget ctx field ell fieldBits indexBits=
      SchoofPointTraceWork.traceBudget ctx field ell+(Nat.size ell+6)+1+remainderBudget fieldBits indexBits+26 := by
  unfold budget scanBudget SchoofPointTraceWork.traceBudget
  omega

theorem selected_unique_iff (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (field ell fieldBits indexBits : Nat)
    (fieldBound : field.size≤fieldBits) (indexBound : ell.size≤ indexBits) (point image second : Point)
    (pointGood : GoodPoint p height width point) (imageGood : GoodPoint p height width image)
    (secondGood : GoodPoint p height width second) (state : Runtime) (valid : Valid ctx state) (value : Nat) :
    (run ctx input field ell point image second state).result=.ok (.unique value) ↔
      SchoofPointTraceWork.traceReference ctx input field ell point image second=.ok [value] := by
  rw [(body_checked ctx input inputBound field ell fieldBits indexBits fieldBound indexBound point image second
    pointGood imageGood secondGood state valid).1,SchoofPointTraceWork.selection_unique_iff]

theorem failed_query (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (field ell fieldBits indexBits : Nat)
    (fieldBound : field.size≤fieldBits) (indexBound : ell.size≤ indexBits) (point image second : Point)
    (pointGood : GoodPoint p height width point) (imageGood : GoodPoint p height width image)
    (secondGood : GoodPoint p height width second) (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (run ctx input field ell point image second state).result=.error value) : uncached ctx value=none := by
  have reference := (body_checked ctx input inputBound field ell fieldBits indexBits fieldBound indexBound point image second
    pointGood imageGood secondGood state valid).1.symm.trans failed
  have coordinate : SchoofPointTraceWork.traceReference ctx input field ell point image second=.error value := by
    cases answer : SchoofPointTraceWork.traceReference ctx input field ell point image second with
    | error coordinate =>
        have same : coordinate=value := by
          have errorSame : (Except.error coordinate : Except Value Selection)=.error value := by
            simpa only [SchoofPointTraceWork.selectionReference,answer,Except.bind] using reference
          exact Except.error.inj errorSame
        subst value
        rfl
    | ok result =>
        simp only [SchoofPointTraceWork.selectionReference,answer,Except.bind] at reference
        cases reference
  exact SchoofPointExceptionValues.failed_query (manualArithmetic ctx)
    (SchoofIntegerExceptions.traceScan (manualArithmetic ctx) (SchoofPointDoubleWork.coefficient ctx input) field ell point image second)
    value coordinate

end Cryptopals.SchoofPreparedTraceBody
