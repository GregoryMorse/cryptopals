import SchoofGeneratedRetryWork
import SchoofRetainedLeafCorrectness

set_option autoImplicit false

/-! Exact trace correctness of the computed cost-bearing retry evaluator.
The mathematical domain and geometric component invariant pass through
the literal computed children. Every terminal visit is proved unique;
neither a source-success callback nor a supplied correct answer is used. -/
namespace Cryptopals.SchoofGeneratedRetryCorrectness

open Polynomial SchoofFixedCanonicalArrays SchoofPointRuntime SchoofPreparedRootTransport
open SchoofWholeNormSplitWork SchoofRetryNodeDomain SchoofPreparedAttemptWork
open SchoofRetainedRetryStep SchoofGeneratedRetryWork QuadraticTwistCount

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem branched_geometry (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (original : Polynomial (ZMod p)) (baseCurve : List Int)
    (cubic : node.val.context.cubic=baseCurve)
    (valid : SchoofComponentInvariant.Valid original (denote p baseCurve) (component node.val.context node.val.prepared.root))
    (report : SplitReport p height width) (allowance : Nat) (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank node.val ∧
      SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank node.val)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight node.val)
    (paid : report.cost+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤allowance+childPotential node.val)
    (selected : step origin input node=.branched report allowance lg rg ranks conserved paid) :
    (SchoofComponentInvariant.Valid original (denote p baseCurve) (component report.left.context report.left.prepared.root) ∧ report.left.context.cubic=baseCurve) ∧
      (SchoofComponentInvariant.Valid original (denote p baseCurve) (component report.right.context report.right.prepared.root) ∧ report.right.context.cubic=baseCurve) := by
  obtain ⟨value,observed,reportEq⟩ := branched_fields origin input node.val node.property report allowance lg rg ranks conserved paid selected
  let failed := failure origin input node.val node.property value observed
  have parent : SchoofComponentInvariant.Valid original (denote p node.val.context.cubic) (component node.val.context node.val.prepared.root) := by
    rw [cubic]
    exact valid
  have children := SchoofReachedSplitReport.children_valid node.val node.property value (visit origin input node.val).state failed original input.a parent
  have cubics := SchoofReachedSplitReport.children_cubic node.val node.property value (visit origin input node.val).state failed input.a
  rw [reportEq]
  exact ⟨⟨by simpa only [prepend,cubic] using children.1,cubics.1.trans cubic⟩,
    ⟨by simpa only [prepend,cubic] using children.2,cubics.2.trans cubic⟩⟩

theorem branched_covers (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (report : SplitReport p height width) (allowance : Nat) (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank node.val ∧
      SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank node.val)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight node.val)
    (paid : report.cost+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤allowance+childPotential node.val)
    (selected : step origin input node=.branched report allowance lg rg ranks conserved paid)
    {K : Type*} [Field K] (hom : ZMod p →+* K) (x y : K)
    (point : (component node.val.context node.val.prepared.root).compatibleOver hom (denote p node.val.context.cubic) x y) :
    (component report.left.context report.left.prepared.root).compatibleOver hom (denote p node.val.context.cubic) x y ∨
      (component report.right.context report.right.prepared.root).compatibleOver hom (denote p node.val.context.cubic) x y := by
  obtain ⟨value,observed,reportEq⟩ := branched_fields origin input node.val node.property report allowance lg rg ranks conserved paid selected
  rw [reportEq]
  exact SchoofReachedSplitReport.covers node.val node.property value (visit origin input node.val).state
    (failure origin input node.val node.property value observed) input.a hom x y point

variable {K : Type} [Field K] [DecidableEq K] [CharP K p] [IsAlgClosed K]

theorem execute_correct (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (hom : ZMod p →+* K) (baseCurve : List Int) (b : Int)
    [(shortCurve (input.a : K) (b : K)).IsElliptic] (original : Polynomial (ZMod p))
    (field : input.field=(p : Int)) (odd : p%2=1) (twoNonzero : (2 : K)≠0)
    (actual : Nat) (actualBound : actual< input.ell)
    (geometry : SchoofSourceRetry.Geometry p hom original baseCurve input.a b input.ell actual)
    (node : Node p height width) : node.val.context.cubic=baseCurve →
    SchoofComponentInvariant.Valid original (denote p baseCurve) (component node.val.context node.val.prepared.root) →
    (SchoofGeneratedRetryWork.execute origin input node).answer=some actual := by
  induction node using (measure nodeRank).wf.induction with
  | h node ih =>
      intro cubic valid
      cases selected : step origin input node with
      | finished answer state cost allowance bounded paid =>
          have unique := SchoofRetainedLeafCorrectness.finished_unique origin input node.val node.property hom baseCurve b original
            cubic valid field odd twoNonzero actual actualBound geometry answer state cost allowance bounded paid selected
          rw [SchoofGeneratedRetryWork.answer_equation,selected]
          dsimp only
          exact (SchoofRetryResultWork.decode_iff answer actual).mpr unique
      | branched report allowance lg rg ranks conserved paid =>
          have children := branched_geometry origin input node original baseCurve cubic valid report allowance lg rg ranks conserved paid selected
          have leftAnswer := ih (⟨report.left,lg⟩ : Node p height width) ranks.1 children.1.2 children.1.1
          have rightAnswer := ih (⟨report.right,rg⟩ : Node p height width) ranks.2 children.2.2 children.2.1
          rw [SchoofGeneratedRetryWork.answer_equation,selected]
          dsimp only
          simp only [leftAnswer,rightAnswer,SchoofRetryResultWork.merge_agrees]

theorem matches_source_retry (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (backend : SchoofPreparedHost.Backend) (hom : ZMod p →+* K) (baseCurve : List Int) (b : Int)
    [(shortCurve (input.a : K) (b : K)).IsElliptic] (original : Polynomial (ZMod p))
    (field : input.field=(p : Int)) (odd : p%2=1) (twoNonzero : (2 : K)≠0)
    (actual : Nat) (actualBound : actual< input.ell) (squarefree : Squarefree original)
    (inverse quotient : Polynomial (ZMod p))
    (unit : denote p baseCurve*inverse=original*quotient+1)
    (geometry : SchoofSourceRetry.Geometry p hom original baseCurve input.a b input.ell actual)
    (node : Node p height width) (cubic : node.val.context.cubic=baseCurve)
    (valid : SchoofComponentInvariant.Valid original (denote p baseCurve) (component node.val.context node.val.prepared.root)) :
    (SchoofGeneratedRetryWork.execute origin input node).answer=
      SchoofSplitTermination.retryTrace (denote p baseCurve)
        (SchoofSourceRetry.attempt backend p hom original baseCurve input.a b input.ell actual odd twoNonzero actualBound squarefree inverse quotient unit geometry)
        (component node.val.context node.val.prepared.root) := by
  rw [execute_correct origin input hom baseCurve b original field odd twoNonzero actual actualBound geometry node cubic valid]
  exact (SchoofSourceRetry.retry_correct_with_budget backend p hom original baseCurve input.a b input.ell actual odd twoNonzero actualBound squarefree
    inverse quotient unit geometry _ valid).1.symm

end Cryptopals.SchoofGeneratedRetryCorrectness
