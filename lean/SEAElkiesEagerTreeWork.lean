import SEAElkiesRetainedRetryStep
import SEAElkiesEagerAgreementWork
import SchoofPartialRetryWork

set_option autoImplicit false
set_option Elab.async false

/-! The complete eager retry tree has no waiting siblings. Its degree
envelope comes from the proved rank decreases, while weights and retained
potentials are the existing exact measures of constructed children. -/
namespace Cryptopals.SEAElkiesEagerTreeWork

open SchoofPointRuntime SchoofWholeNormSplitWork SchoofRetryNodeDomain

abbrev Node (p height width : Nat) [Fact (Nat.Prime p)] := {child : Child p height width // Good child}

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def nodeRank (node : Node p height width) : Nat := SchoofConstructedChildMeasure.rank node.val
noncomputable def nodeWeight (node : Node p height width) : Nat := SchoofConstructedChildMeasure.weight node.val
def nodePotential (node : Node p height width) : Nat := childPotential node.val

noncomputable def step (origin : Context p height width) (input : SEAElkiesRetainedRetryStep.Inputs origin) (node : Node p height width) :
    SEAElkiesRetainedRetryStep.Action input.ell node.val :=
  SEAElkiesRetainedRetryStep.execute origin input node.val node.property

noncomputable def nodeBudget (origin : Context p height width) (input : SEAElkiesRetainedRetryStep.Inputs origin)
    (node : Node p height width) : Nat :=
  SEAElkiesRetainedRetryStep.localBudget (step origin input node)+SEAElkiesEagerAgreementWork.budget input.ell.size

def AllVisited {C : Type*} : SchoofPartialRetryWork.Tree C → Prop
  | .waiting _ => False
  | .finished _ _ _ => True
  | .branched _ _ _ left right => AllVisited left ∧ AllVisited right

theorem all_visited_count {C : Type*} (tree : SchoofPartialRetryWork.Tree C) (complete : AllVisited tree) :
    SchoofPartialRetryWork.visited tree=SchoofPartialRetryWork.created tree := by
  induction tree with
  | waiting => cases complete
  | finished => rfl
  | branched node fee saved left right ihl ihr =>
      simp only [SchoofPartialRetryWork.visited,SchoofPartialRetryWork.created,ihl complete.1,ihr complete.2]

theorem smaller_degree (child parent : Child p height width)
    (smaller : SchoofConstructedChildMeasure.rank child<SchoofConstructedChildMeasure.rank parent) :
    child.context.initial.length≤parent.context.initial.length := by
  change (SchoofPreparedRootTransport.component child.context child.prepared.root).rank<
    (SchoofPreparedRootTransport.component parent.context parent.prepared.root).rank at smaller
  rw [SchoofConstructedChildMeasure.component_rank,SchoofConstructedChildMeasure.component_rank] at smaller
  have a : (if child.prepared.root.isNone then 1 else 0)≤1 := by split <;> omega
  have b : (if parent.prepared.root.isNone then 1 else 0)≤1 := by split <;> omega
  omega

def DegreeBound (maximum : Nat) : SchoofPartialRetryWork.Tree (Node p height width) → Prop
  | .waiting node | .finished node _ _ => node.val.context.initial.length≤maximum
  | .branched node _ _ left right => node.val.context.initial.length≤maximum ∧ DegreeBound maximum left ∧ DegreeBound maximum right

theorem degree_mono (small large : Nat) (order : small≤large) (tree : SchoofPartialRetryWork.Tree (Node p height width))
    (bound : DegreeBound small tree) : DegreeBound large tree := by
  induction tree with
  | waiting => exact bound.trans order
  | finished => exact bound.trans order
  | branched node fee saved left right ihl ihr => exact ⟨bound.1.trans order,ihl bound.2.1,ihr bound.2.2⟩

theorem positive (node : Node p height width) : 0<nodeWeight node := SchoofConstructedChildMeasure.positive node.val

end Cryptopals.SEAElkiesEagerTreeWork
