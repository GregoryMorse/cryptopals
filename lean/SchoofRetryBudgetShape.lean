import SchoofGeneratedRetryWork

set_option autoImplicit false

/-! Retry budgets depend on polynomial degree and host policy, not on the
coefficient arrays or stored curve values. Congruence preserves the exact
existing budgets, including nonmonotone reducer dispatch, instead of
assuming that a smaller degree always costs less. -/
namespace Cryptopals.SchoofRetryBudgetShape

open SchoofPointRuntime SchoofPointRegisters

variable {p height width : Nat}

theorem operation_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (operation : Operation) :
    operationBudget first operation=operationBudget second operation := by
  cases operation <;> simp only [operationBudget,degree]

theorem schedule_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (program : List Instruction) :
    budget first program=budget second program := by
  induction program with
  | nil => rfl
  | cons head tail ih => simp only [budget,operation_congr first second degree,ih]

theorem double_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) :
    SchoofPointDoubleWork.doubleBudget first=SchoofPointDoubleWork.doubleBudget second := by
  simp only [SchoofPointDoubleWork.doubleBudget,SchoofPointDoubleWork.finiteBudget,SchoofPointDoubleWork.bodyBudget,
    schedule_congr first second degree]

theorem csharp_add_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) :
    SchoofPointAdditionWork.addBudget first=SchoofPointAdditionWork.addBudget second := by
  simp only [SchoofPointAdditionWork.addBudget,SchoofPointAdditionWork.finiteBudget,SchoofPointAdditionWork.choiceBudget,
    SchoofPointAdditionWork.tailBudget,schedule_congr first second degree,double_congr first second degree]

theorem python_add_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) :
    SchoofPointPythonAdditionWork.addBudget first=SchoofPointPythonAdditionWork.addBudget second := by
  simp only [SchoofPointPythonAdditionWork.addBudget,SchoofPointPythonAdditionWork.finiteBudget,SchoofPointPythonAdditionWork.choiceBudget,
    SchoofPointPythonAdditionWork.baseBudget,SchoofPointPythonAdditionWork.baseFiniteBudget,SchoofPointPythonAdditionWork.rBudget,
    SchoofPointAdditionWork.tailBudget,schedule_congr first second degree,double_congr first second degree]

theorem host_add_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp) :
    SchoofPointHostWork.addBudget first=SchoofPointHostWork.addBudget second := by
  simp only [SchoofPointHostWork.addBudget,host,csharp_add_congr first second degree,python_add_congr first second degree]

theorem equality_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) :
    SchoofPointEqualityWork.sameBudget first=SchoofPointEqualityWork.sameBudget second := by
  simp only [SchoofPointEqualityWork.sameBudget,SchoofPointEqualityWork.coordinateBudget,schedule_congr first second degree]

theorem scalar_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp) (scalar : Nat) :
    SchoofPointScalarWork.scaleBudget first scalar=SchoofPointScalarWork.scaleBudget second scalar := by
  simp only [SchoofPointScalarWork.scaleBudget,SchoofPointScalarWork.loopBudget,host_add_congr first second degree host,double_congr first second degree]

theorem scan_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp) (limit remaining : Nat) :
    SchoofPointScanWork.scanBudget first limit remaining=SchoofPointScanWork.scanBudget second limit remaining := by
  simp only [SchoofPointScanWork.scanBudget,equality_congr first second degree,host_add_congr first second degree host]

theorem body_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp)
    (field ell fieldBits indexBits : Nat) :
    SchoofPreparedTraceBody.budget first field ell fieldBits indexBits=SchoofPreparedTraceBody.budget second field ell fieldBits indexBits := by
  simp only [SchoofPreparedTraceBody.budget,SchoofPreparedTraceBody.scanBudget,scalar_congr first second degree host,
    host_add_congr first second degree host,scan_congr first second degree host]

theorem read_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp)
    (field : Int) (ell fieldBits indexBits : Nat) :
    SchoofPreparedAttemptWork.readBudget first field ell fieldBits indexBits=SchoofPreparedAttemptWork.readBudget second field ell fieldBits indexBits := by
  simp only [SchoofPreparedAttemptWork.readBudget,SchoofPreparedAttemptWork.afterBudget,SchoofPreparedPointReads.budget,
    body_congr first second degree host,degree]

theorem visit_congr (origin first second : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp) :
    SchoofRetainedAttemptWork.freshBudget first (SchoofRetainedRetryStep.rebase origin first input)=
      SchoofRetainedAttemptWork.freshBudget second (SchoofRetainedRetryStep.rebase origin second input) := by
  simp only [SchoofRetainedAttemptWork.freshBudget,SchoofRetainedAttemptWork.arithmeticBudget,
    SchoofRetainedAttemptWork.queries,SchoofRetainedRetryStep.rebase,read_congr first second degree host,queryBudget,degree]

theorem initialization_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp) :
    SchoofPreparedStartContracts.initialBudget first=SchoofPreparedStartContracts.initialBudget second := by
  simp only [SchoofPreparedStartContracts.initialBudget,degree,host]

theorem prefix_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) :
    SchoofSplitGcdPrefix.budget first=SchoofSplitGcdPrefix.budget second := by simp only [SchoofSplitGcdPrefix.budget,degree]

theorem coefficient_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) :
    SchoofCoefficientGcdWork.budget first=SchoofCoefficientGcdWork.budget second := by simp only [SchoofCoefficientGcdWork.budget,degree]

theorem signs_congr (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) :
    SchoofSignRootValidation.budget first=SchoofSignRootValidation.budget second := by
  simp only [SchoofSignRootValidation.budget,SchoofSignRootValidation.squareBudget,SchoofSelectedRootWork.budget,degree]

end Cryptopals.SchoofRetryBudgetShape
