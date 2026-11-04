import SEAElkiesConstructorProvenance
import SEAElkiesRetryGeometry

set_option autoImplicit false
set_option Elab.async false

/-! Accepted leaf selection retains constructor provenance and original
curve/host data. The leaf and its point are derived from the actual eager
evaluation, not supplied by a selector or successful execution transcript. -/
namespace Cryptopals.SEAElkiesReadyRetryGeometry

open SchoofPointRuntime SchoofRetryNodeDomain SchoofWholeNormSplitWork
open SEAElkiesRetainedRetryStep SEAElkiesEagerTreeWork SEAElkiesConstructorProvenance
open SchoofPreparedRootTransport SchoofFixedCanonicalArrays SEAElkiesRetryGeometry

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem branched_provenance (origin : Context p height width) (input : Inputs origin) (node : Node p height width)
    (report : SplitReport p height width) (limit : Nat) (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left < SchoofConstructedChildMeasure.rank node.val ∧
      SchoofConstructedChildMeasure.rank report.right < SchoofConstructedChildMeasure.rank node.val)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight node.val)
    (paid : report.cost+statePotential node.val.context report.state+childPotential report.left+childPotential report.right ≤ limit+childPotential node.val)
    (selected : step origin input node=.branched report limit lg rg ranks conserved paid) :
    Ready report.left ∧ Ready report.right ∧ report.left.context.csharp=node.val.context.csharp ∧
      report.right.context.csharp=node.val.context.csharp := by
  obtain ⟨value,observed,same⟩ := branched_fields origin input node.val node.property report limit lg rg ranks conserved paid selected
  rw [same]
  have ready := reached_ready node.val node.property value (visit origin input node.val).state
    (failure origin input node.val node.property value observed) input.a
  have host := reached_fields node.val node.property value (visit origin input node.val).state
    (failure origin input node.val node.property value observed) input.a
  exact ⟨ready.1,ready.2,host⟩

theorem returned_leaf (origin : Context p height width) (input : Inputs origin)
    {K : Type*} [Field K] (hom : ZMod p →+* K) (node : Node p height width) :
    Ready node.val → ∀ (value : Nat) (x y : K), (SEAElkiesEagerRetryWork.execute origin input node).answer=some value →
      (component node.val.context node.val.prepared.root).compatibleOver hom (denote p node.val.context.cubic) x y →
      ∃ leaf : Node p height width, (visit origin input leaf.val).result=.ok (some value) ∧
        (component leaf.val.context leaf.val.prepared.root).compatibleOver hom (denote p leaf.val.context.cubic) x y ∧
        Ready leaf.val ∧ leaf.val.context.csharp=node.val.context.csharp ∧
        leaf.val.context.cubic=node.val.context.cubic ∧ leaf.val.context.initial.length ≤ node.val.context.initial.length := by
  induction node using (measure nodeRank).wf.induction with
  | h node ih =>
      intro ready value x y returned point
      cases selected : step origin input node with
      | finished answer state cost limit bounded paid =>
          rw [SEAElkiesEagerRetryWork.answer_equation,selected] at returned
          change answer=some value at returned
          have actual := finished_result origin input node.val node.property answer state cost limit bounded paid selected
          rw [returned] at actual
          exact ⟨node,actual,point,ready,rfl,rfl,le_rfl⟩
      | branched report limit lg rg ranks conserved paid =>
          have both := (returned_branched_iff origin input node report limit lg rg ranks conserved paid selected value).mp returned
          have provenance := branched_provenance origin input node report limit lg rg ranks conserved paid selected
          have cubics := branched_cubic origin input node report limit lg rg ranks conserved paid selected
          rcases branched_covers origin input node report limit lg rg ranks conserved paid selected hom x y point with leftPoint|rightPoint
          · have compatible : (component report.left.context report.left.prepared.root).compatibleOver hom (denote p report.left.context.cubic) x y := by
              rw [cubics.1]; exact leftPoint
            obtain ⟨leaf,actual,leafPoint,leafReady,host,cubic,degree⟩ :=
              ih ⟨report.left,lg⟩ ranks.1 provenance.1 value x y both.1 compatible
            exact ⟨leaf,actual,leafPoint,leafReady,host.trans provenance.2.2.1,cubic.trans cubics.1,
              degree.trans (smaller_degree report.left node.val ranks.1)⟩
          · have compatible : (component report.right.context report.right.prepared.root).compatibleOver hom (denote p report.right.context.cubic) x y := by
              rw [cubics.2]; exact rightPoint
            obtain ⟨leaf,actual,leafPoint,leafReady,host,cubic,degree⟩ :=
              ih ⟨report.right,rg⟩ ranks.2 provenance.2.1 value x y both.2 compatible
            exact ⟨leaf,actual,leafPoint,leafReady,host.trans provenance.2.2.2,cubic.trans cubics.2,
              degree.trans (smaller_degree report.right node.val ranks.2)⟩

end Cryptopals.SEAElkiesReadyRetryGeometry
