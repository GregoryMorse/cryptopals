import SchoofRetryUniformBudget

set_option autoImplicit false

/-! Resume a computed first action on its stored children. The first
action is consumed once. Both children were already constructed, the
left is evaluated first, and a stopped left preserves the unvisited
right child's potential. The first-node price is kept separate from
the common descendant price. -/
namespace Cryptopals.SchoofRetryResumeWork

open SchoofPointRuntime SchoofWholeNormSplitWork SchoofRetryNodeDomain
open SchoofRetainedRetryStep SchoofGeneratedRetryWork SchoofRetryResultWork
open SchoofPartialRetryWork

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem branch_work (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (report : SplitReport p height width) (allowance : Nat)
    (lg : Good report.left) (rg : Good report.right)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight node.val)
    (paid : report.cost+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤allowance+childPotential node.val)
    (left right : SchoofPartialRetryWork.Tree (Node p height width))
    (leftPaid : work left+retained nodePotential left≤(2*nodeWeight ⟨report.left,lg⟩-1)*SchoofRetryUniformBudget.uniformBudget origin input+childPotential report.left)
    (rightPaid : work right+retained nodePotential right≤(2*nodeWeight ⟨report.right,rg⟩-1)*SchoofRetryUniformBudget.uniformBudget origin input+childPotential report.right)
    (fee : Nat) (feeBound : fee≤controlBudget input.indexBits) :
    work (.branched node (report.cost+fee) (statePotential node.val.context report.state) left right)+
      retained nodePotential (.branched node (report.cost+fee) (statePotential node.val.context report.state) left right)≤
      allowance+controlBudget input.indexBits+(2*nodeWeight node-2)*SchoofRetryUniformBudget.uniformBudget origin input+nodePotential node := by
  have lp := positive (⟨report.left,lg⟩ : Node p height width)
  have rp := positive (⟨report.right,rg⟩ : Node p height width)
  change nodeWeight ⟨report.left,lg⟩+nodeWeight ⟨report.right,rg⟩=nodeWeight node at conserved
  have counts : (2*nodeWeight ⟨report.left,lg⟩-1)+(2*nodeWeight ⟨report.right,rg⟩-1)=2*nodeWeight node-2 := by omega
  have price : (2*nodeWeight ⟨report.left,lg⟩-1)*SchoofRetryUniformBudget.uniformBudget origin input+
      (2*nodeWeight ⟨report.right,rg⟩-1)*SchoofRetryUniformBudget.uniformBudget origin input=
      (2*nodeWeight node-2)*SchoofRetryUniformBudget.uniformBudget origin input := by rw [← Nat.add_mul,counts]
  simp only [work,retained]
  change _≤allowance+controlBudget input.indexBits+(2*nodeWeight node-2)*SchoofRetryUniformBudget.uniformBudget origin input+childPotential node.val
  omega

structure Output (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (action : Action input.ell node.val) where
  answer : Option Nat
  tree : SchoofPartialRetryWork.Tree (Node p height width)
  root_eq : root tree=node
  bounded : ∀ value, answer=some value → value< input.ell
  paid : work tree+retained nodePotential tree≤localBudget action+controlBudget input.indexBits+
    (2*nodeWeight node-2)*SchoofRetryUniformBudget.uniformBudget origin input+nodePotential node

noncomputable def execute (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (action : Action input.ell node.val) : Output origin input node action :=
  match action with
  | .finished answer state cost allowance bounded paid =>
      ⟨decode answer,.finished node (cost+6) (statePotential node.val.context state),rfl,decode_bound input.ell answer bounded,
        by have fee := finish_fee input.indexBits; change cost+6+statePotential node.val.context state≤allowance+controlBudget input.indexBits+_+childPotential node.val; omega⟩
  | .branched report allowance lg rg ranks conserved paid =>
      let leftNode : Node p height width := ⟨report.left,lg⟩
      let rightNode : Node p height width := ⟨report.right,rg⟩
      let left := SchoofGeneratedRetryWork.execute origin input leftNode
      let leftPaid := SchoofRetryUniformBudget.complete_cost origin input leftNode
      match observedLeft : left.answer with
      | none =>
          ⟨none,.branched node (report.cost+2) (statePotential node.val.context report.state) left.tree (.waiting rightNode),rfl,
            (by intro value impossible; cases impossible),
            branch_work origin input node report allowance lg rg conserved paid left.tree (.waiting rightNode) leftPaid
              (by simp only [work,retained,nodePotential,rightNode,Nat.zero_add]; omega)
              2 (by unfold controlBudget; omega)⟩
      | some leftAnswer =>
          let right := SchoofGeneratedRetryWork.execute origin input rightNode
          let leftBound : ∀ value, (some leftAnswer : Option Nat)=some value → value< input.ell := by
            intro value same; cases same; exact left.bounded leftAnswer observedLeft
          ⟨merge (some leftAnswer) right.answer,
            .branched node (report.cost+tailFee (some leftAnswer) right.answer) (statePotential node.val.context report.state) left.tree right.tree,rfl,
            merge_bound input.ell (some leftAnswer) right.answer leftBound,
            branch_work origin input node report allowance lg rg conserved paid left.tree right.tree leftPaid
              (SchoofRetryUniformBudget.complete_cost origin input rightNode)
              (tailFee (some leftAnswer) right.answer) (tail_fee_bound input.ell input.indexBits input.indexBound _ _ leftBound right.bounded)⟩

theorem answer_equation (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (action : Action input.ell node.val) :
    (execute origin input node action).answer=
      match action with
      | .finished answer _ _ _ _ _ => decode answer
      | .branched report _ lg rg _ _ _ =>
          match (SchoofGeneratedRetryWork.execute origin input (⟨report.left,lg⟩ : Node p height width)).answer with
          | none => none
          | some value => merge (some value) (SchoofGeneratedRetryWork.execute origin input (⟨report.right,rg⟩ : Node p height width)).answer := by
  cases action with
  | finished => rfl
  | branched report allowance lg rg ranks conserved paid =>
      unfold execute
      dsimp only
      split
      · rename_i observed
        conv_rhs => rw [observed]
      · rename_i value observed
        conv_rhs => rw [observed]

theorem complete_cost (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (action : Action input.ell node.val) :
    work (execute origin input node action).tree+retained nodePotential (execute origin input node action).tree≤
      localBudget action+controlBudget input.indexBits+(2*nodeWeight node-2)*SchoofRetryUniformBudget.uniformBudget origin input+nodePotential node :=
  (execute origin input node action).paid

end Cryptopals.SchoofRetryResumeWork
