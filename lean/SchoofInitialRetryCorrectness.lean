import SchoofInitialRetryWork
import SchoofGeneratedRetryCorrectness

set_option autoImplicit false

/-! First-entry checks preserve the exact reference result on the
squarefree/coprime domain. The first split's computed children inherit
the actual geometry, so the cost-bearing first-entry controller recovers
the same genuine trace as every generated descendant. -/
namespace Cryptopals.SchoofInitialRetryCorrectness

open Polynomial SchoofFixedCanonicalArrays SchoofPointRuntime SchoofPreparedRootTransport
open SchoofWholeNormSplitWork SchoofRetryNodeDomain SchoofPreparedAttemptWork
open SchoofRetainedRetryStep SchoofGeneratedRetryWork QuadraticTwistCount

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem visit_erasure (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (child : Child p height width) (good : Good child) :
    (SchoofInitialRetryStep.visit origin input child good).result.bind
      (fun answer => .ok (SchoofInitialRetryStep.project answer))=(visit origin input child).result := by
  have regular := SchoofRetainedAttemptWork.erasure child.context (rebase origin child.context input) child.prepared good.built.1
    ⟨child.prepared.state,[]⟩ good.built.1.valid
  change (visit origin input child).result=afterReference child.context input.field input.ell input.a child.prepared
    (SchoofPreparedPointReads.pointReference child.context child.prepared.root) at regular
  rw [(SchoofInitialRetryStep.closed origin input child good).1,
    SchoofVerifiedInitialAttemptWork.accepted_reference child.context input.field input.ell input.a child.prepared
      ⟨child.prepared.state,[]⟩ good.built.1.valid good.squarefree good.cubicUnit,regular]
  change _=afterReference child.context input.field input.ell input.a child.prepared (SchoofPreparedPointReads.pointReference child.context child.prepared.root)
  cases afterReference child.context input.field input.ell input.a child.prepared (SchoofPreparedPointReads.pointReference child.context child.prepared.root) <;> rfl

theorem branched_geometry (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (original : Polynomial (ZMod p)) (baseCurve : List Int)
    (cubic : node.val.context.cubic=baseCurve)
    (valid : SchoofComponentInvariant.Valid original (denote p baseCurve) (component node.val.context node.val.prepared.root))
    (report : SplitReport p height width) (allowance : Nat) (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank node.val ∧
      SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank node.val)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight node.val)
    (paid : report.cost+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤allowance+childPotential node.val)
    (selected : SchoofInitialRetryStep.execute origin input node.val node.property=.branched report allowance lg rg ranks conserved paid) :
    (SchoofComponentInvariant.Valid original (denote p baseCurve) (component report.left.context report.left.prepared.root) ∧ report.left.context.cubic=baseCurve) ∧
      (SchoofComponentInvariant.Valid original (denote p baseCurve) (component report.right.context report.right.prepared.root) ∧ report.right.context.cubic=baseCurve) := by
  obtain ⟨value,observed,reportEq⟩ := SchoofInitialRetryStep.branched_fields origin input node.val node.property report allowance lg rg ranks conserved paid selected
  let failed := SchoofInitialRetryStep.failure origin input node.val node.property value observed
  have parent : SchoofComponentInvariant.Valid original (denote p node.val.context.cubic) (component node.val.context node.val.prepared.root) := by
    rw [cubic]
    exact valid
  have children := SchoofReachedSplitReport.children_valid node.val node.property value (SchoofInitialRetryStep.visit origin input node.val node.property).state failed original input.a parent
  have cubics := SchoofReachedSplitReport.children_cubic node.val node.property value (SchoofInitialRetryStep.visit origin input node.val node.property).state failed input.a
  rw [reportEq]
  exact ⟨⟨by simpa only [prepend,cubic] using children.1,cubics.1.trans cubic⟩,
    ⟨by simpa only [prepend,cubic] using children.2,cubics.2.trans cubic⟩⟩

variable {K : Type} [Field K] [DecidableEq K] [CharP K p] [IsAlgClosed K]

theorem finished_unique (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (hom : ZMod p →+* K) (baseCurve : List Int) (b : Int)
    [(shortCurve (input.a : K) (b : K)).IsElliptic] (original : Polynomial (ZMod p))
    (cubic : node.val.context.cubic=baseCurve)
    (valid : SchoofComponentInvariant.Valid original (denote p baseCurve) (component node.val.context node.val.prepared.root))
    (field : input.field=(p : Int)) (odd : p%2=1) (twoNonzero : (2 : K)≠0)
    (actual : Nat) (actualBound : actual< input.ell)
    (geometry : SchoofSourceRetry.Geometry p hom original baseCurve input.a b input.ell actual)
    (answer : Result) (state : Runtime) (cost allowance : Nat) (bounded : ResultGood input.ell answer)
    (paid : cost+statePotential node.val.context state≤allowance+childPotential node.val)
    (selected : SchoofInitialRetryStep.execute origin input node.val node.property=.finished answer state cost allowance bounded paid) :
    answer=.selected (.unique actual) := by
  obtain ⟨originalAnswer,returned,same⟩ := SchoofInitialRetryStep.finished_result origin input node.val node.property answer state cost allowance bounded paid selected
  have erased := visit_erasure origin input node.val node.property
  rw [returned] at erased
  have observed : (visit origin input node.val).result=.ok answer := by simpa only [Except.bind,same] using erased.symm
  exact SchoofRetainedLeafCorrectness.visit_return_unique origin input node.val node.property hom baseCurve b original cubic valid
    field odd twoNonzero actual actualBound geometry answer observed

theorem execute_correct (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (hom : ZMod p →+* K) (baseCurve : List Int) (b : Int)
    [(shortCurve (input.a : K) (b : K)).IsElliptic] (original : Polynomial (ZMod p))
    (field : input.field=(p : Int)) (odd : p%2=1) (twoNonzero : (2 : K)≠0)
    (actual : Nat) (actualBound : actual< input.ell)
    (geometry : SchoofSourceRetry.Geometry p hom original baseCurve input.a b input.ell actual)
    (node : Node p height width) (cubic : node.val.context.cubic=baseCurve)
    (valid : SchoofComponentInvariant.Valid original (denote p baseCurve) (component node.val.context node.val.prepared.root)) :
    (SchoofInitialRetryWork.execute origin input node).answer=some actual := by
  rw [SchoofInitialRetryWork.execute,SchoofRetryResumeWork.answer_equation]
  cases selected : SchoofInitialRetryStep.execute origin input node.val node.property with
  | finished answer state cost allowance bounded paid =>
      have unique := finished_unique origin input node hom baseCurve b original cubic valid field odd twoNonzero actual actualBound geometry
        answer state cost allowance bounded paid selected
      dsimp only
      exact (SchoofRetryResultWork.decode_iff answer actual).mpr unique
  | branched report allowance lg rg ranks conserved paid =>
      have children := branched_geometry origin input node original baseCurve cubic valid report allowance lg rg ranks conserved paid selected
      have leftAnswer := SchoofGeneratedRetryCorrectness.execute_correct origin input hom baseCurve b original field odd twoNonzero actual actualBound geometry
        ⟨report.left,lg⟩ children.1.2 children.1.1
      have rightAnswer := SchoofGeneratedRetryCorrectness.execute_correct origin input hom baseCurve b original field odd twoNonzero actual actualBound geometry
        ⟨report.right,rg⟩ children.2.2 children.2.1
      dsimp only
      simp only [leftAnswer,rightAnswer,SchoofRetryResultWork.merge_agrees]

end Cryptopals.SchoofInitialRetryCorrectness
