import SchoofPointScanWork

set_option autoImplicit false

/-! Compose bounded input points with the complete scalar, target-add and
candidate scan reports. Unique-match selection is explicit; ambiguity is
a mathematical rejection, never a fabricated split coordinate. Deriving
the prepared input points/runtime is the separate next obligation. -/
namespace Cryptopals.SchoofPointTraceWork

open SchoofSignedProductWork SchoofUnitCacheLookupWork
open SchoofPointRuntime SchoofReachedWork SchoofPointSchedules
open SchoofPointScheduleBounds SchoofPointBranchRules SchoofPointExceptionValues
open SchoofCandidateListWork

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem source_scalar_domain (characteristic ell : Nat) (positive : 0<ell) :
    0≤(characteristic : Int)%(ell : Int) ∧
      ((characteristic : Int)%(ell : Int)).toNat=characteristic%ell ∧ characteristic%ell<ell := by
  rw [← Int.natCast_emod]
  exact ⟨Int.natCast_nonneg _,Int.toNat_natCast _,Nat.mod_lt _ positive⟩

def SelectionGood (limit : Nat) : Selection → Prop
  | .unique value => value<limit
  | _ => True

def selectRun (limit : Nat) (values : List Nat) : Run Runtime Value Selection :=
  returnRun (select values) (Nat.size limit+6)

theorem select_checked (ctx : Context p height width) (limit : Nat) (values : List Nat)
    (good : SchoofPointScanWork.ListGood limit values) :
    Checked ctx 0 (Nat.size limit+6) (selectRun limit values) (.ok (select values)) (SelectionGood limit) := by
  apply return_checked
  cases values with
  | nil => trivial
  | cons value rest =>
      cases rest with
      | nil => exact good.2 value (by simp)
      | cons next tail => trivial

def selectionReference (reference : Except Value (List Nat)) : Except Value Selection :=
  reference.bind (fun values => .ok (select values))

theorem selection_unique_iff (reference : Except Value (List Nat)) (value : Nat) :
    selectionReference reference=.ok (.unique value) ↔ reference=.ok [value] := by
  cases reference with
  | error coordinate => simp only [selectionReference,Except.bind,reduceCtorEq]
  | ok values => simp only [selectionReference,Except.bind,Except.ok.injEq,select_unique_iff]

theorem selection_rejected_iff (reference : Except Value (List Nat)) :
    (∃ result, selectionReference reference=.ok result ∧ ∀ value, result≠.unique value) ↔
      ∃ values, reference=.ok values ∧ values.length≠1 := by
  cases reference with
  | error coordinate =>
      constructor
      · rintro ⟨result,impossible,_⟩
        cases impossible
      · rintro ⟨values,impossible,_⟩
        cases impossible
  | ok values =>
      simp only [selectionReference,Except.bind,Except.ok.injEq]
      constructor
      · rintro ⟨result,same,rejected⟩
        subst result
        exact ⟨values,rfl,(select_rejected_iff values).mp rejected⟩
      · rintro ⟨given,same,rejected⟩
        cases same
        exact ⟨select values,rfl,(select_rejected_iff values).mpr rejected⟩

noncomputable def traceLists (ctx : Context p height width) (input : List Int)
    (characteristic ell : Nat) (point image second : Point) : Run Runtime Value (List Nat) :=
  bind (SchoofPointScalarWork.scalePoint ctx input (characteristic%ell) point) (fun scaled =>
    bind (SchoofPointHostWork.addHost ctx input second scaled) (fun target =>
      SchoofPointScanWork.scan ctx input ell target image))

noncomputable def traceReference (ctx : Context p height width) (input : List Int)
    (characteristic ell : Nat) (point image second : Point) : Except Value (List Nat) :=
  toExcept (SchoofIntegerExceptions.traceScan (manualArithmetic ctx)
    (SchoofPointDoubleWork.coefficient ctx input) characteristic ell point image second)

def traceQueries (characteristic ell : Nat) : Nat :=
  8*Nat.size (characteristic%ell)+(6+SchoofPointScanWork.queries ell)

def traceBudget (ctx : Context p height width) (characteristic ell : Nat) : Nat :=
  SchoofPointScalarWork.scaleBudget ctx (characteristic%ell)+
    (SchoofPointHostWork.addBudget ctx+SchoofPointScanWork.scanBudget ctx ell ell+1)+1

theorem trace_reference_step (ctx : Context p height width) (input : List Int)
    (characteristic ell : Nat) (point image second : Point) :
    traceReference ctx input characteristic ell point image second=
      (SchoofPointScalarWork.scaleReference ctx input (characteristic%ell) point).bind (fun scaled =>
        (SchoofPointAdditionWork.addReference ctx input second scaled).bind (fun target =>
          SchoofPointScanWork.matchesReference ctx input target image ell 0 (SchoofPointDoubleWork.infinite ctx))) := by
  simp only [traceReference,SchoofIntegerExceptions.traceScan,bind_result]
  rfl

theorem trace_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (characteristic ell : Nat) (point image second : Point)
    (pointGood : GoodPoint p height width point) (imageGood : GoodPoint p height width image)
    (secondGood : GoodPoint p height width second) :
    Checked ctx (traceQueries characteristic ell) (traceBudget ctx characteristic ell)
      (traceLists ctx input characteristic ell point image second)
      (traceReference ctx input characteristic ell point image second) (SchoofPointScanWork.ListGood ell) := by
  have afterScale (scaled : Point) (scaledGood : GoodPoint p height width scaled) :=
    checked_bind ctx 6 (SchoofPointHostWork.addBudget ctx) (SchoofPointScanWork.queries ell)
      (SchoofPointScanWork.scanBudget ctx ell ell) (SchoofPointHostWork.addHost ctx input second scaled)
      (fun target => SchoofPointScanWork.scan ctx input ell target image)
      (SchoofPointAdditionWork.addReference ctx input second scaled)
      (fun target => SchoofPointScanWork.matchesReference ctx input target image ell 0 (SchoofPointDoubleWork.infinite ctx))
      (GoodPoint p height width) (SchoofPointScanWork.ListGood ell)
      (SchoofPointHostWork.add_checked ctx input inputBound second scaled secondGood scaledGood)
      (fun target good => SchoofPointScanWork.scan_checked ctx input inputBound ell target image good imageGood)
  have joined := checked_bind ctx (8*Nat.size (characteristic%ell))
    (SchoofPointScalarWork.scaleBudget ctx (characteristic%ell)) (6+SchoofPointScanWork.queries ell)
    (SchoofPointHostWork.addBudget ctx+SchoofPointScanWork.scanBudget ctx ell ell+1)
    (SchoofPointScalarWork.scalePoint ctx input (characteristic%ell) point)
    (fun scaled => bind (SchoofPointHostWork.addHost ctx input second scaled)
      (fun target => SchoofPointScanWork.scan ctx input ell target image))
    (SchoofPointScalarWork.scaleReference ctx input (characteristic%ell) point)
    (fun scaled => (SchoofPointAdditionWork.addReference ctx input second scaled).bind
      (fun target => SchoofPointScanWork.matchesReference ctx input target image ell 0 (SchoofPointDoubleWork.infinite ctx)))
    (GoodPoint p height width) (SchoofPointScanWork.ListGood ell)
    (SchoofPointScalarWork.scale_checked ctx input inputBound (characteristic%ell) point pointGood) afterScale
  simpa only [traceLists,traceQueries,traceBudget,trace_reference_step] using joined

theorem positive_query_bound (characteristic ell : Nat) (positive : 0<ell) :
    traceQueries characteristic ell=8*Nat.size (characteristic%ell)+10*ell := by
  unfold traceQueries SchoofPointScanWork.queries
  omega

noncomputable def trace (ctx : Context p height width) (input : List Int)
    (characteristic ell : Nat) (point image second : Point) : Run Runtime Value Selection :=
  bind (traceLists ctx input characteristic ell point image second) (selectRun ell)

theorem selected_trace_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (characteristic ell : Nat) (point image second : Point)
    (pointGood : GoodPoint p height width point) (imageGood : GoodPoint p height width image)
    (secondGood : GoodPoint p height width second) :
    Checked ctx (traceQueries characteristic ell) (traceBudget ctx characteristic ell+(Nat.size ell+6)+1)
      (trace ctx input characteristic ell point image second)
      (selectionReference (traceReference ctx input characteristic ell point image second)) (SelectionGood ell) := by
  have joined := checked_bind ctx (traceQueries characteristic ell) (traceBudget ctx characteristic ell)
    0 (Nat.size ell+6) (traceLists ctx input characteristic ell point image second) (selectRun ell)
    (traceReference ctx input characteristic ell point image second) (fun values => .ok (select values))
    (SchoofPointScanWork.ListGood ell) (SelectionGood ell)
    (trace_checked ctx input inputBound characteristic ell point image second pointGood imageGood secondGood)
    (fun values good => select_checked ctx ell values good)
  simpa only [trace,selectionReference,Nat.add_zero] using joined

theorem selected_trace_unique_iff (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (characteristic ell : Nat) (point image second : Point)
    (pointGood : GoodPoint p height width point) (imageGood : GoodPoint p height width image)
    (secondGood : GoodPoint p height width second) (state : Runtime) (valid : Valid ctx state) (value : Nat) :
    (trace ctx input characteristic ell point image second state).result=.ok (.unique value) ↔
      traceReference ctx input characteristic ell point image second=.ok [value] := by
  rw [(selected_trace_checked ctx input inputBound characteristic ell point image second
    pointGood imageGood secondGood state valid).1,selection_unique_iff]

theorem trace_option_result (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (characteristic ell : Nat) (point image second : Point)
    (pointGood : GoodPoint p height width point) (imageGood : GoodPoint p height width image)
    (secondGood : GoodPoint p height width second) (state : Runtime) (valid : Valid ctx state) :
    (traceLists ctx input characteristic ell point image second state).result.toOption=
      SchoofIntegerTraceRecovery.traceScan (manualArithmetic ctx) (SchoofPointDoubleWork.coefficient ctx input)
        characteristic ell point image second := by
  rw [(trace_checked ctx input inputBound characteristic ell point image second pointGood imageGood secondGood state valid).1]
  exact (erase_result (manualArithmetic ctx) _).trans
    (SchoofIntegerExceptions.erase_traceScan _ _ characteristic ell point image second)

theorem trace_failed_query (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (characteristic ell : Nat) (point image second : Point)
    (pointGood : GoodPoint p height width point) (imageGood : GoodPoint p height width image)
    (secondGood : GoodPoint p height width second) (state : Runtime) (valid : Valid ctx state) (value : Value)
    (failed : (traceLists ctx input characteristic ell point image second state).result=.error value) :
    uncached ctx value=none :=
  failed_query (manualArithmetic ctx)
    (SchoofIntegerExceptions.traceScan (manualArithmetic ctx) (SchoofPointDoubleWork.coefficient ctx input)
      characteristic ell point image second) value
    ((trace_checked ctx input inputBound characteristic ell point image second pointGood imageGood secondGood state valid).1.symm.trans failed)

end Cryptopals.SchoofPointTraceWork
