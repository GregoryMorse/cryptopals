import SEAElkiesEagerRetryWork

set_option autoImplicit false
set_option Elab.async false

/-! The new eager source controller uses the existing computed split's
geometric contracts. Every accepted geometric parent point reaches a
real accepted leaf with the same scalar, also over arbitrary extensions.
No leaf selector, split selector or successful trajectory is supplied. -/
namespace Cryptopals.SEAElkiesRetryGeometry

open SchoofPointRuntime SchoofRetryNodeDomain SchoofWholeNormSplitWork
open SEAElkiesRetainedRetryStep SEAElkiesEagerTreeWork
open SchoofPreparedRootTransport SchoofFixedCanonicalArrays

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem branched_cubic (origin : Context p height width) (input : Inputs origin) (node : Node p height width)
    (report : SplitReport p height width) (limit : Nat) (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank node.val ∧
      SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank node.val)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight node.val)
    (paid : report.cost+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤limit+childPotential node.val)
    (selected : step origin input node=.branched report limit lg rg ranks conserved paid) :
    report.left.context.cubic=node.val.context.cubic ∧ report.right.context.cubic=node.val.context.cubic := by
  obtain ⟨value,observed,same⟩ := branched_fields origin input node.val node.property report limit lg rg ranks conserved paid selected
  rw [same]
  exact SchoofReachedSplitReport.children_cubic node.val node.property value (visit origin input node.val).state
    (failure origin input node.val node.property value observed) input.a

theorem branched_valid (origin : Context p height width) (input : Inputs origin) (node : Node p height width)
    (report : SplitReport p height width) (limit : Nat) (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank node.val ∧
      SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank node.val)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight node.val)
    (paid : report.cost+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤limit+childPotential node.val)
    (selected : step origin input node=.branched report limit lg rg ranks conserved paid)
    (original : Polynomial (ZMod p))
    (valid : SchoofComponentInvariant.Valid original (denote p node.val.context.cubic) (component node.val.context node.val.prepared.root)) :
    SchoofComponentInvariant.Valid original (denote p node.val.context.cubic) (component report.left.context report.left.prepared.root) ∧
      SchoofComponentInvariant.Valid original (denote p node.val.context.cubic) (component report.right.context report.right.prepared.root) := by
  obtain ⟨value,observed,same⟩ := branched_fields origin input node.val node.property report limit lg rg ranks conserved paid selected
  rw [same]
  exact SchoofReachedSplitReport.children_valid node.val node.property value (visit origin input node.val).state
    (failure origin input node.val node.property value observed) original input.a valid

theorem branched_covers (origin : Context p height width) (input : Inputs origin) (node : Node p height width)
    (report : SplitReport p height width) (limit : Nat) (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank node.val ∧
      SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank node.val)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight node.val)
    (paid : report.cost+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤limit+childPotential node.val)
    (selected : step origin input node=.branched report limit lg rg ranks conserved paid)
    {K : Type*} [Field K] (hom : ZMod p →+* K) (x y : K)
    (point : (component node.val.context node.val.prepared.root).compatibleOver hom (denote p node.val.context.cubic) x y) :
    (component report.left.context report.left.prepared.root).compatibleOver hom (denote p node.val.context.cubic) x y ∨
      (component report.right.context report.right.prepared.root).compatibleOver hom (denote p node.val.context.cubic) x y := by
  obtain ⟨value,observed,same⟩ := branched_fields origin input node.val node.property report limit lg rg ranks conserved paid selected
  rw [same]
  exact SchoofReachedSplitReport.covers node.val node.property value (visit origin input node.val).state
    (failure origin input node.val node.property value observed) input.a hom x y point

theorem returned_branched_iff (origin : Context p height width) (input : Inputs origin) (node : Node p height width)
    (report : SplitReport p height width) (limit : Nat) (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank node.val ∧
      SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank node.val)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight node.val)
    (paid : report.cost+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤limit+childPotential node.val)
    (selected : step origin input node=.branched report limit lg rg ranks conserved paid) (value : Nat) :
    (SEAElkiesEagerRetryWork.execute origin input node).answer=some value ↔
      (SEAElkiesEagerRetryWork.execute origin input (⟨report.left,lg⟩ : Node p height width)).answer=some value ∧
      (SEAElkiesEagerRetryWork.execute origin input (⟨report.right,rg⟩ : Node p height width)).answer=some value := by
  rw [SEAElkiesEagerRetryWork.answer_equation,selected]
  exact SEAElkiesEagerAgreementWork.selected_iff _ _ value

theorem returned_geometric_leaf (origin : Context p height width) (input : Inputs origin)
    {K : Type*} [Field K] (hom : ZMod p →+* K) (node : Node p height width) :
    ∀ (value : Nat) (x y : K), (SEAElkiesEagerRetryWork.execute origin input node).answer=some value →
      (component node.val.context node.val.prepared.root).compatibleOver hom (denote p node.val.context.cubic) x y →
      ∃ leaf : Node p height width, (visit origin input leaf.val).result=.ok (some value) ∧
        (component leaf.val.context leaf.val.prepared.root).compatibleOver hom (denote p leaf.val.context.cubic) x y ∧
        leaf.val.context.initial.length≤node.val.context.initial.length := by
  induction node using (measure nodeRank).wf.induction with
  | h node ih =>
      intro value x y returned point
      cases selected : step origin input node with
      | finished answer state cost limit bounded paid =>
          rw [SEAElkiesEagerRetryWork.answer_equation,selected] at returned
          change answer=some value at returned
          have actual := finished_result origin input node.val node.property answer state cost limit bounded paid selected
          rw [returned] at actual
          exact ⟨node,actual,point,le_rfl⟩
      | branched report limit lg rg ranks conserved paid =>
          have both := (returned_branched_iff origin input node report limit lg rg ranks conserved paid selected value).mp returned
          have cubics := branched_cubic origin input node report limit lg rg ranks conserved paid selected
          rcases branched_covers origin input node report limit lg rg ranks conserved paid selected hom x y point with leftPoint|rightPoint
          · have compatible : (component report.left.context report.left.prepared.root).compatibleOver hom (denote p report.left.context.cubic) x y := by
              rw [cubics.1]; exact leftPoint
            obtain ⟨leaf,actual,leafPoint,degree⟩ := ih ⟨report.left,lg⟩ ranks.1 value x y both.1 compatible
            exact ⟨leaf,actual,leafPoint,degree.trans (smaller_degree report.left node.val ranks.1)⟩
          · have compatible : (component report.right.context report.right.prepared.root).compatibleOver hom (denote p report.right.context.cubic) x y := by
              rw [cubics.2]; exact rightPoint
            obtain ⟨leaf,actual,leafPoint,degree⟩ := ih ⟨report.right,rg⟩ ranks.2 value x y both.2 compatible
            exact ⟨leaf,actual,leafPoint,degree.trans (smaller_degree report.right node.val ranks.2)⟩

end Cryptopals.SEAElkiesRetryGeometry
