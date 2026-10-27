import SchoofRetainedRetryStep
import SchoofRetryResultWork
import SchoofPartialRetryWork

set_option autoImplicit false

/-! The actual generated, source-order retry evaluator. Its input is a
constructed node in the proved mathematical domain. Local actions are
computed by the retained visit/split dispatcher; recursive calls consume
the stored children. The returned tree and its accounting law are outputs
of this well-founded computation, not an assumed finite execution tree. -/
namespace Cryptopals.SchoofGeneratedRetryWork

open SchoofPointRuntime SchoofPreparedAttemptWork SchoofWholeNormSplitWork
open SchoofRetryNodeDomain SchoofRetainedRetryStep SchoofRetryResultWork

abbrev Node (p height width : Nat) [Fact (Nat.Prime p)] := {child : Child p height width // Good child}

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def nodeRank (node : Node p height width) : Nat := SchoofConstructedChildMeasure.rank node.val
noncomputable def nodeWeight (node : Node p height width) : Nat := SchoofConstructedChildMeasure.weight node.val
def nodePotential (node : Node p height width) : Nat := childPotential node.val

noncomputable def step (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) (node : Node p height width) : Action input.ell node.val :=
  SchoofRetainedRetryStep.execute origin input node.val node.property

noncomputable def nodeBudget (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) (node : Node p height width) : Nat :=
  localBudget (step origin input node)+controlBudget input.indexBits

theorem positive (node : Node p height width) : 0<nodeWeight node := SchoofConstructedChildMeasure.positive node.val

theorem finished_law (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (answer : Result) (state : Runtime) (cost allowance : Nat)
    (bounded : ResultGood input.ell answer) (paid : cost+statePotential node.val.context state≤allowance+childPotential node.val)
    (selected : step origin input node=.finished answer state cost allowance bounded paid) :
    SchoofPartialRetryWork.Law nodeWeight nodePotential (nodeBudget origin input)
      (.finished node (cost+6) (statePotential node.val.context state)) := by
  refine .finished node _ _ (positive node) ?_
  have fee := finish_fee input.indexBits
  change cost+6+statePotential node.val.context state≤localBudget (step origin input node)+controlBudget input.indexBits+childPotential node.val
  rw [selected]
  change cost+6+statePotential node.val.context state≤allowance+controlBudget input.indexBits+childPotential node.val
  omega

theorem branched_law (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (report : SplitReport p height width) (allowance : Nat)
    (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank node.val ∧
      SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank node.val)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight node.val)
    (paid : report.cost+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤allowance+childPotential node.val)
    (selected : step origin input node=.branched report allowance lg rg ranks conserved paid)
    (left right : SchoofPartialRetryWork.Tree (Node p height width))
    (leftRoot : SchoofPartialRetryWork.root left=⟨report.left,lg⟩)
    (rightRoot : SchoofPartialRetryWork.root right=⟨report.right,rg⟩)
    (leftLaw : SchoofPartialRetryWork.Law nodeWeight nodePotential (nodeBudget origin input) left)
    (rightLaw : SchoofPartialRetryWork.Law nodeWeight nodePotential (nodeBudget origin input) right)
    (fee : Nat) (feeBound : fee≤controlBudget input.indexBits) :
    SchoofPartialRetryWork.Law nodeWeight nodePotential (nodeBudget origin input)
      (.branched node (report.cost+fee) (statePotential node.val.context report.state) left right) := by
  refine .branched node _ _ left right leftLaw rightLaw ?_ ?_
  · rw [leftRoot,rightRoot]
    exact conserved
  · rw [leftRoot,rightRoot]
    change report.cost+fee+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤
      localBudget (step origin input node)+controlBudget input.indexBits+childPotential node.val
    rw [selected]
    change report.cost+fee+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤
      allowance+controlBudget input.indexBits+childPotential node.val
    omega

structure Output (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) (node : Node p height width) where
  answer : Option Nat
  tree : SchoofPartialRetryWork.Tree (Node p height width)
  root_eq : SchoofPartialRetryWork.root tree=node
  bounded : ∀ value, answer=some value → value< input.ell
  law : SchoofPartialRetryWork.Law nodeWeight nodePotential (nodeBudget origin input) tree

noncomputable def execute (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) : Output origin input node :=
  match selected : step origin input node with
  | .finished answer state cost allowance bounded paid =>
      ⟨decode answer,.finished node (cost+6) (statePotential node.val.context state),rfl,
        decode_bound input.ell answer bounded,
        finished_law origin input node answer state cost allowance bounded paid selected⟩
  | .branched report allowance lg rg ranks conserved paid =>
      let leftNode : Node p height width := ⟨report.left,lg⟩
      let rightNode : Node p height width := ⟨report.right,rg⟩
      let left := execute origin input leftNode
      match observedLeft : left.answer with
      | none =>
          ⟨none,.branched node (report.cost+2) (statePotential node.val.context report.state) left.tree (.waiting rightNode),rfl,
            (by intro value impossible; cases impossible),
            branched_law origin input node report allowance lg rg ranks conserved paid selected left.tree (.waiting rightNode)
              left.root_eq rfl left.law (.waiting rightNode (positive rightNode)) 2 (by unfold controlBudget; omega)⟩
      | some leftAnswer =>
          let right := execute origin input rightNode
          let leftBound : ∀ value, (some leftAnswer : Option Nat)=some value → value< input.ell := by
            intro value same
            cases same
            exact left.bounded leftAnswer observedLeft
          ⟨merge (some leftAnswer) right.answer,
            .branched node (report.cost+tailFee (some leftAnswer) right.answer) (statePotential node.val.context report.state) left.tree right.tree,rfl,
            merge_bound input.ell (some leftAnswer) right.answer leftBound,
            branched_law origin input node report allowance lg rg ranks conserved paid selected left.tree right.tree left.root_eq right.root_eq left.law right.law
              (tailFee (some leftAnswer) right.answer) (tail_fee_bound input.ell input.indexBits input.indexBound _ _ leftBound right.bounded)⟩
termination_by nodeRank node
decreasing_by
  all_goals
    dsimp only [nodeRank]
    first | exact ranks.1 | exact ranks.2

theorem answer_equation (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) (node : Node p height width) :
    (execute origin input node).answer=
      match step origin input node with
      | .finished answer _ _ _ _ _ => decode answer
      | .branched report _ lg rg _ _ _ =>
          match (execute origin input (⟨report.left,lg⟩ : Node p height width)).answer with
          | none => none
          | some value => merge (some value) (execute origin input (⟨report.right,rg⟩ : Node p height width)).answer := by
  rw [execute]
  split
  · rename_i answer state cost allowance bounded paid selected
    conv_rhs => rw [selected]
  · rename_i report allowance lg rg ranks conserved paid selected
    conv_rhs => rw [selected]
    dsimp only
    split
    · rename_i observedLeft
      conv_rhs => rw [observedLeft]
    · rename_i value observedLeft
      conv_rhs => rw [observedLeft]

theorem generated_law (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) (node : Node p height width) :
    SchoofPartialRetryWork.Law nodeWeight nodePotential (nodeBudget origin input) (execute origin input node).tree :=
  (execute origin input node).law

theorem complete_cost (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) (node : Node p height width) :
    SchoofPartialRetryWork.work (execute origin input node).tree+SchoofPartialRetryWork.retained nodePotential (execute origin input node).tree≤
      SchoofPartialRetryWork.allowance (nodeBudget origin input) (execute origin input node).tree+nodePotential node := by
  simpa only [(execute origin input node).root_eq] using
    SchoofPartialRetryWork.complete_cost nodeWeight nodePotential (nodeBudget origin input) _ (execute origin input node).law

theorem created_bound (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) (node : Node p height width) :
    SchoofPartialRetryWork.created (execute origin input node).tree≤2*nodeWeight node-1 := by
  simpa only [(execute origin input node).root_eq] using
    SchoofPartialRetryWork.created_bound nodeWeight nodePotential (nodeBudget origin input) _ (execute origin input node).law

theorem visited_bound (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) (node : Node p height width) :
    SchoofPartialRetryWork.visited (execute origin input node).tree≤2*nodeWeight node-1 :=
  (SchoofPartialRetryWork.visited_le_created _).trans (created_bound origin input node)

theorem splits_bound (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) (node : Node p height width) :
    SchoofPartialRetryWork.splits (execute origin input node).tree≤nodeWeight node-1 := by
  simpa only [(execute origin input node).root_eq] using
    SchoofPartialRetryWork.split_bound nodeWeight nodePotential (nodeBudget origin input) _ (execute origin input node).law

theorem returned_bound (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) (node : Node p height width)
    (value : Nat) (returned : (execute origin input node).answer=some value) : value< input.ell :=
  (execute origin input node).bounded value returned

theorem uniform_complete_cost (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (bound : Nat)
    (envelope : SchoofPartialRetryWork.Envelope (nodeBudget origin input) bound (execute origin input node).tree) :
    SchoofPartialRetryWork.work (execute origin input node).tree+SchoofPartialRetryWork.retained nodePotential (execute origin input node).tree≤
      (2*nodeWeight node-1)*bound+nodePotential node := by
  simpa only [(execute origin input node).root_eq] using
    SchoofPartialRetryWork.uniform_complete_cost nodeWeight nodePotential (nodeBudget origin input) bound _ (execute origin input node).law envelope

end Cryptopals.SchoofGeneratedRetryWork
