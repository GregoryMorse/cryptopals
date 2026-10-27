import SchoofRetainedRetryStep

set_option autoImplicit false

/-! The first retained visit includes the once-only squarefree/cubic
checks. Subsequent visits use SchoofRetainedRetryStep and do not repeat
these checks. Every failure fact and local accounting field is derived
from the actual first report. -/
namespace Cryptopals.SchoofInitialRetryStep

open SchoofPointRuntime SchoofWholeNormSplitWork SchoofRetryNodeDomain
open SchoofRetainedRetryStep SchoofPreparedAttemptWork

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

def project : SchoofVerifiedInitialAttemptWork.Result → Result
  | .attempt answer => answer
  | _ => .initializationRejected

theorem project_good (ell : Nat) (answer : SchoofVerifiedInitialAttemptWork.Result)
    (good : SchoofVerifiedInitialAttemptWork.Good ell answer) : ResultGood ell (project answer) := by
  cases answer <;> exact good

noncomputable def visit (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) :
    SchoofReachedWork.Report Runtime Value SchoofVerifiedInitialAttemptWork.Result :=
  SchoofVerifiedInitialAttemptWork.afterConstruction child.context input.field input.ell input.a child.prepared
    ⟨child.prepared.state,[]⟩ good.built.1.valid

def visitBudget (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) : Nat :=
  SchoofVerifiedInitialAttemptWork.afterBudget child.context input.field input.ell input.fieldBits input.indexBits+
    SchoofPointTraceWork.traceQueries input.field.toNat input.ell*
      queryBudget child.context (SchoofPointTraceWork.traceQueries input.field.toNat input.ell)

theorem closed (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) :
    (visit origin input child good).result=SchoofVerifiedInitialAttemptWork.afterReference child.context input.field input.ell input.a
      child.prepared ⟨child.prepared.state,[]⟩ good.built.1.valid ∧
    Valid child.context (visit origin input child good).state ∧
    (∀ answer, (visit origin input child good).result=.ok answer → ResultGood input.ell (project answer)) ∧
    (visit origin input child good).cost+statePotential child.context (visit origin input child good).state≤
      visitBudget origin input child+childPotential child := by
  obtain ⟨erased,valid,growth,post,paid⟩ := SchoofVerifiedInitialAttemptWork.after_closed child.context input.wide input.field input.ell
    input.fieldBits input.indexBits input.fieldBound input.indexBound input.a input.aBound child.prepared good.built.1
    ⟨child.prepared.state,[]⟩ good.built.1.valid
  refine ⟨erased,valid,fun answer returned => project_good input.ell answer (post answer returned),?_⟩
  change _≤SchoofVerifiedInitialAttemptWork.afterBudget child.context input.field input.ell input.fieldBits input.indexBits+
    SchoofPointTraceWork.traceQueries input.field.toNat input.ell*
      queryBudget child.context (0+SchoofPointTraceWork.traceQueries input.field.toNat input.ell)+childPotential child at paid
  simpa only [Nat.zero_add,visit,visitBudget] using paid

theorem failure (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) (value : Value)
    (observed : (visit origin input child good).result=.error value) :
    SchoofReachedSplitReport.Failure child value (visit origin input child good).state := by
  have erased := (closed origin input child good).1.symm.trans observed
  exact ⟨SchoofVerifiedInitialAttemptWork.after_failed_reduced child.context input.field input.ell input.a child.prepared _ good.built.1.valid value erased,
    (closed origin input child good).2.1,
    SchoofVerifiedInitialAttemptWork.after_failed_query child.context input.field input.ell input.a child.prepared _ good.built.1.valid value erased,
    fun raw selected => SchoofSignedTraceOperands.verified_after_failed_constant child.context input.field input.ell input.a child.prepared raw selected
      _ good.built.1.valid value erased⟩

noncomputable def execute (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) : Action input.ell child :=
  let actual := visit origin input child good
  match observed : actual.result with
  | .ok answer => .finished (project answer) actual.state actual.cost (visitBudget origin input child)
      ((closed origin input child good).2.2.1 answer observed) (closed origin input child good).2.2.2
  | .error value =>
      let failed := failure origin input child good value observed
      let report := SchoofReachedSplitReport.execute child good value actual.state failed input.a
      let allowance := SchoofReachedSplitReport.budget child good value actual.state failed
      let aBound := input.aBound.2 input.a (by simp)
      let children := SchoofReachedSplitReport.children_good child good value actual.state failed input.wide input.a aBound
      .branched (prepend actual.cost report) (visitBudget origin input child+allowance) children.1 children.2
        (SchoofReachedSplitReport.ranks_decrease child good value actual.state failed input.a)
        (SchoofReachedSplitReport.weights_conserved child good value actual.state failed input.a) (by
          have first := (closed origin input child good).2.2.2
          have next := SchoofReachedSplitReport.complete_cost child good value actual.state failed input.wide input.a aBound
          change actual.cost+report.cost+statePotential child.context report.state+childPotential report.left+childPotential report.right≤_
          change actual.cost+statePotential child.context actual.state≤visitBudget origin input child+childPotential child at first
          change report.cost+statePotential child.context report.state+childPotential report.left+childPotential report.right≤allowance+statePotential child.context actual.state at next
          omega)

theorem finished_result (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) (answer : Result) (state : Runtime) (cost allowance : Nat)
    (bounded : ResultGood input.ell answer) (paid : cost+statePotential child.context state≤allowance+childPotential child)
    (selected : execute origin input child good=.finished answer state cost allowance bounded paid) :
    ∃ original, (visit origin input child good).result=.ok original ∧ project original=answer := by
  unfold execute at selected
  dsimp only at selected
  split at selected
  · cases selected
    exact ⟨_,by assumption,rfl⟩
  · cases selected

theorem branched_fields (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) (report : SplitReport p height width) (allowance : Nat)
    (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank child ∧
      SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank child)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight child)
    (paid : report.cost+statePotential child.context report.state+childPotential report.left+childPotential report.right≤allowance+childPotential child)
    (selected : execute origin input child good=.branched report allowance lg rg ranks conserved paid) :
    ∃ value, ∃ observed : (visit origin input child good).result=.error value,
      report=prepend (visit origin input child good).cost (SchoofReachedSplitReport.execute child good value (visit origin input child good).state
        (failure origin input child good value observed) input.a) := by
  unfold execute at selected
  dsimp only at selected
  split at selected
  · cases selected
  · rename_i value observed
    cases selected
    exact ⟨value,observed,rfl⟩

end Cryptopals.SchoofInitialRetryStep
