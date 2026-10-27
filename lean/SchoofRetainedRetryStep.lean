import SchoofReachedSplitReport
import SchoofRetainedAttemptWork

set_option autoImplicit false

/-! Complete actual local retry step, starting from an already constructed
node. Proof fields below are outputs of the computed visit/split, never
callbacks supplied by a caller. Both constructed children, the retained
parent state, and all work before the failed coordinate are kept. -/
namespace Cryptopals.SchoofRetainedRetryStep

open SchoofPointRuntime SchoofPreparedAttemptWork SchoofWholeNormSplitWork
open SchoofRetryNodeDomain SchoofPreparedStartContracts

abbrev Value := SchoofPairProductWork.Value
abbrev SplitReport := SchoofConstructedProperReport.Report

variable {p height width : Nat} [Fact (Nat.Prime p)]

def rebase (origin ctx : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) : SchoofRetainedAttemptWork.Inputs ctx :=
  ⟨input.wide,input.field,input.ell,input.fieldBits,input.indexBits,input.fieldBound,input.indexBound,input.a,input.aBound⟩

noncomputable def visit (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) (child : Child p height width) :
    SchoofReachedWork.Report Runtime Value Result :=
  SchoofRetainedAttemptWork.run child.context (rebase origin child.context input) child.prepared ⟨child.prepared.state,[]⟩

def visitBudget (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) (child : Child p height width) : Nat :=
  SchoofRetainedAttemptWork.freshBudget child.context (rebase origin child.context input)

theorem visit_paid (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) :
    (visit origin input child).cost+statePotential child.context (visit origin input child).state≤visitBudget origin input child+childPotential child :=
  SchoofRetainedAttemptWork.fresh_complete_cost child.context _ child.prepared good.built.1

theorem failure (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) (value : Value)
    (observed : (visit origin input child).result=.error value) : SchoofReachedSplitReport.Failure child value (visit origin input child).state := by
  let localInput := rebase origin child.context input
  have generated := good.built.1
  have valid := generated.valid
  exact ⟨SchoofRetainedAttemptWork.failed_reduced child.context localInput child.prepared generated _ valid value observed,
    SchoofRetainedAttemptWork.state_valid child.context localInput child.prepared generated _ valid,
    SchoofRetainedAttemptWork.failed_query child.context localInput child.prepared generated _ valid value observed,
    fun raw selected => SchoofRetainedAttemptWork.signed_failed_constant child.context localInput child.prepared generated raw selected _ valid value observed⟩

theorem returned_good (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) (answer : Result)
    (observed : (visit origin input child).result=.ok answer) : ResultGood input.ell answer :=
  SchoofRetainedAttemptWork.returned_good child.context (rebase origin child.context input) child.prepared good.built.1 _ good.built.1.valid answer observed

def prepend (first : Nat) (report : SplitReport p height width) : SplitReport p height width :=
  ⟨report.left,report.right,report.state,first+report.cost⟩

inductive Action (ell : Nat) (child : Child p height width) where
  | finished (answer : Result) (state : Runtime) (cost budget : Nat)
      (bounded : ResultGood ell answer)
      (paid : cost+statePotential child.context state≤budget+childPotential child)
  | branched (report : SplitReport p height width) (budget : Nat)
      (leftGood : Good report.left) (rightGood : Good report.right)
      (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank child ∧
        SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank child)
      (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight child)
      (paid : report.cost+statePotential child.context report.state+childPotential report.left+childPotential report.right≤budget+childPotential child)

noncomputable def execute (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) : Action input.ell child :=
  let actual := visit origin input child
  match observed : actual.result with
  | .ok answer => .finished answer actual.state actual.cost (visitBudget origin input child)
      (returned_good origin input child good answer observed) (visit_paid origin input child good)
  | .error value =>
      let failed := failure origin input child good value observed
      let report := SchoofReachedSplitReport.execute child good value actual.state failed input.a
      let budget := SchoofReachedSplitReport.budget child good value actual.state failed
      let aBound := input.aBound.2 input.a (by simp)
      let children := SchoofReachedSplitReport.children_good child good value actual.state failed input.wide input.a aBound
      .branched (prepend actual.cost report) (visitBudget origin input child+budget) children.1 children.2
        (SchoofReachedSplitReport.ranks_decrease child good value actual.state failed input.a)
        (SchoofReachedSplitReport.weights_conserved child good value actual.state failed input.a) (by
          have first := visit_paid origin input child good
          have next := SchoofReachedSplitReport.complete_cost child good value actual.state failed input.wide input.a aBound
          change actual.cost+report.cost+statePotential child.context report.state+childPotential report.left+childPotential report.right≤_
          change actual.cost+statePotential child.context actual.state≤visitBudget origin input child+childPotential child at first
          change report.cost+statePotential child.context report.state+childPotential report.left+childPotential report.right≤budget+statePotential child.context actual.state at next
          omega)

def localBudget {ell : Nat} {child : Child p height width} : Action ell child → Nat
  | .finished _ _ _ limit _ _ => limit
  | .branched _ limit _ _ _ _ _ => limit

def localCost {ell : Nat} {child : Child p height width} : Action ell child → Nat
  | .finished _ _ cost _ _ _ => cost
  | .branched report _ _ _ _ _ _ => report.cost

def finalParentPotential {ell : Nat} {child : Child p height width} : Action ell child → Nat
  | .finished _ state _ _ _ _ => statePotential child.context state
  | .branched report _ _ _ _ _ _ => statePotential child.context report.state

def childPotentials {ell : Nat} {child : Child p height width} : Action ell child → Nat
  | .finished _ _ _ _ _ _ => 0
  | .branched report _ _ _ _ _ _ => childPotential report.left+childPotential report.right

theorem complete_cost (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) :
    localCost (execute origin input child good)+finalParentPotential (execute origin input child good)+childPotentials (execute origin input child good)≤
      localBudget (execute origin input child good)+childPotential child := by
  cases execute origin input child good with
  | finished answer state cost budget bounded paid => simpa only [localBudget,localCost,finalParentPotential,childPotentials,Nat.add_zero] using paid
  | branched report budget lg rg ranks conserved paid => simpa only [localBudget,localCost,finalParentPotential,childPotentials,Nat.add_assoc] using paid

theorem finished_result (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) (answer : Result) (state : Runtime) (cost budget : Nat)
    (bounded : ResultGood input.ell answer) (paid : cost+statePotential child.context state≤budget+childPotential child)
    (selected : execute origin input child good=.finished answer state cost budget bounded paid) :
    (visit origin input child).result=.ok answer := by
  unfold execute at selected
  dsimp only at selected
  split at selected
  · cases selected
    assumption
  · cases selected

theorem branched_fields (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) (report : SplitReport p height width) (budget : Nat)
    (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank child ∧
      SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank child)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight child)
    (paid : report.cost+statePotential child.context report.state+childPotential report.left+childPotential report.right≤budget+childPotential child)
    (selected : execute origin input child good=.branched report budget lg rg ranks conserved paid) :
    ∃ value, ∃ observed : (visit origin input child).result=.error value,
      report=prepend (visit origin input child).cost (SchoofReachedSplitReport.execute child good value (visit origin input child).state
        (failure origin input child good value observed) input.a) := by
  unfold execute at selected
  dsimp only at selected
  split at selected
  · cases selected
  · rename_i value observed
    cases selected
    exact ⟨value,observed,rfl⟩

end Cryptopals.SchoofRetainedRetryStep
