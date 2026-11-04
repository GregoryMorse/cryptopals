import SEAElkiesRetainedSplitDomain

set_option autoImplicit false
set_option Elab.async false

/-! An actual Elkies node computes its one-image scan and, on a reached
split, the existing full manual dispatcher. All child domains, measures,
constructor work and abandoned parent work are derived from those source
bodies. The original full kernel is passed unchanged to every child. -/
namespace Cryptopals.SEAElkiesRetainedRetryStep

open SchoofPointRuntime SchoofWholeNormSplitWork SchoofRetryNodeDomain

abbrev Inputs {p height width : Nat} (ctx : Context p height width) := SEAElkiesRetainedScanWork.Inputs ctx
abbrev SplitReport := SchoofConstructedProperReport.Report

variable {p height width : Nat} [Fact (Nat.Prime p)]

def rebase (origin next : Context p height width) (input : Inputs origin) : Inputs next where
  wide := input.wide
  ell := input.ell
  level := input.level
  a := input.a
  aBound := input.aBound
  kernelLow := input.kernelLow
  kernelLead := input.kernelLead

omit [Fact (Nat.Prime p)] in
theorem original_kernel_retained (origin next : Context p height width) (input : Inputs origin) :
    (rebase origin next input).kernelLow=input.kernelLow ∧ (rebase origin next input).kernelLead=input.kernelLead := ⟨rfl,rfl⟩

noncomputable def visit (origin : Context p height width) (input : Inputs origin) (child : Child p height width) :
    SchoofReachedWork.Report Runtime SchoofPairProductWork.Value (Option Nat) :=
  SEAElkiesRetainedScanWork.execute child.context (rebase origin child.context input) child.prepared ⟨child.prepared.state,[]⟩

def visitBudget (origin : Context p height width) (input : Inputs origin) (child : Child p height width) : Nat :=
  let localInput := rebase origin child.context input
  let q := SEAElkiesRetainedScanWork.queries child.context localInput
  SEAElkiesRetainedScanWork.budget child.context localInput+q*queryBudget child.context q

theorem visit_paid (origin : Context p height width) (input : Inputs origin) (child : Child p height width) (good : Good child) :
    (visit origin input child).cost+statePotential child.context (visit origin input child).state ≤
      visitBudget origin input child+childPotential child := by
  have bound := (SEAElkiesRetainedScanWork.complete child.context (rebase origin child.context input) child.prepared
    good.built.1 ⟨child.prepared.state,[]⟩ good.built.1.valid).2.2
  simpa only [visit,visitBudget,entries,List.length_nil,Nat.zero_add,childPotential,statePotential] using bound

theorem visit_bounded (origin : Context p height width) (input : Inputs origin) (child : Child p height width) (good : Good child)
    (answer : Option Nat) (returned : (visit origin input child).result=.ok answer) :
    ∀ value, answer=some value → value < input.ell := by
  intro value same
  rw [same] at returned
  exact (SEAElkiesRetainedScanWork.returned_range child.context (rebase origin child.context input) child.prepared
    good.built.1 ⟨child.prepared.state,[]⟩ good.built.1.valid value returned).2

theorem failure (origin : Context p height width) (input : Inputs origin) (child : Child p height width) (good : Good child)
    (value : SchoofPairProductWork.Value) (failed : (visit origin input child).result=.error value) :
    SchoofReachedSplitReport.Failure child value (visit origin input child).state :=
  SEAElkiesRetainedSplitDomain.failure child (rebase origin child.context input) good.built.1
    ⟨child.prepared.state,[]⟩ good.built.1.valid value failed

def prepend (before : Nat) (report : SplitReport p height width) : SplitReport p height width :=
  ⟨report.left,report.right,report.state,before+report.cost⟩

inductive Action (ell : Nat) (child : Child p height width) where
  | finished (answer : Option Nat) (state : Runtime) (cost budget : Nat)
      (bounded : ∀ value, answer=some value → value < ell)
      (paid : cost+statePotential child.context state ≤ budget+childPotential child)
  | branched (report : SplitReport p height width) (budget : Nat)
      (leftGood : Good report.left) (rightGood : Good report.right)
      (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank child ∧
        SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank child)
      (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight child)
      (paid : report.cost+statePotential child.context report.state+childPotential report.left+childPotential report.right ≤ budget+childPotential child)

noncomputable def execute (origin : Context p height width) (input : Inputs origin)
    (child : Child p height width) (good : Good child) : Action input.ell child :=
  let actual := visit origin input child
  match observed : actual.result with
  | .ok answer => .finished answer actual.state actual.cost (visitBudget origin input child)
      (visit_bounded origin input child good answer observed) (visit_paid origin input child good)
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
          change actual.cost+report.cost+statePotential child.context report.state+childPotential report.left+childPotential report.right ≤ _
          change actual.cost+statePotential child.context actual.state ≤ visitBudget origin input child+childPotential child at first
          change report.cost+statePotential child.context report.state+childPotential report.left+childPotential report.right ≤ budget+statePotential child.context actual.state at next
          omega)

def localBudget {ell : Nat} {child : Child p height width} : Action ell child → Nat
  | .finished _ _ _ limit _ _ => limit
  | .branched _ limit _ _ _ _ _ => limit

theorem finished_result (origin : Context p height width) (input : Inputs origin) (child : Child p height width) (good : Good child)
    (answer : Option Nat) (state : Runtime) (cost limit : Nat) (bounded : ∀ value, answer=some value → value < input.ell)
    (paid : cost+statePotential child.context state ≤ limit+childPotential child)
    (selected : execute origin input child good=.finished answer state cost limit bounded paid) :
    (visit origin input child).result=.ok answer := by
  unfold execute at selected
  dsimp only at selected
  split at selected
  · cases selected; assumption
  · cases selected

theorem branched_fields (origin : Context p height width) (input : Inputs origin) (child : Child p height width) (good : Good child)
    (report : SplitReport p height width) (limit : Nat) (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank child ∧
      SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank child)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight child)
    (paid : report.cost+statePotential child.context report.state+childPotential report.left+childPotential report.right ≤ limit+childPotential child)
    (selected : execute origin input child good=.branched report limit lg rg ranks conserved paid) :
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

end Cryptopals.SEAElkiesRetainedRetryStep
