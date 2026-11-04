import SEAElkiesEagerTreeWork

set_option autoImplicit false
set_option Elab.async false

/-! The actual eager recursive evaluator. Both returned child trees are
computed before set/distinct agreement, including a failed/disagreeing
left answer. No waiting sibling or supplied finite execution tree occurs.
All arithmetic and constructor potentials telescope across the whole tree. -/
namespace Cryptopals.SEAElkiesEagerRetryWork

open SchoofPointRuntime SchoofWholeNormSplitWork SchoofRetryNodeDomain
open SEAElkiesRetainedRetryStep SEAElkiesEagerTreeWork

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem finished_law (origin : Context p height width) (input : Inputs origin) (node : Node p height width)
    (answer : Option Nat) (state : Runtime) (cost limit : Nat)
    (bounded : ∀ value, answer=some value → value < input.ell)
    (paid : cost+statePotential node.val.context state≤limit+childPotential node.val)
    (selected : step origin input node=.finished answer state cost limit bounded paid) :
    SchoofPartialRetryWork.Law nodeWeight nodePotential (nodeBudget origin input)
      (.finished node (cost+6) (statePotential node.val.context state)) := by
  refine .finished node _ _ (positive node) ?_
  have fee := SEAElkiesEagerAgreementWork.finish_fee input.ell.size
  change cost+6+statePotential node.val.context state≤localBudget (step origin input node)+SEAElkiesEagerAgreementWork.budget input.ell.size+childPotential node.val
  rw [selected]
  change cost+6+statePotential node.val.context state≤limit+SEAElkiesEagerAgreementWork.budget input.ell.size+childPotential node.val
  omega

theorem branched_law (origin : Context p height width) (input : Inputs origin) (node : Node p height width)
    (report : SplitReport p height width) (limit : Nat) (lg : Good report.left) (rg : Good report.right)
    (ranks : SchoofConstructedChildMeasure.rank report.left<SchoofConstructedChildMeasure.rank node.val ∧
      SchoofConstructedChildMeasure.rank report.right<SchoofConstructedChildMeasure.rank node.val)
    (conserved : SchoofConstructedChildMeasure.weight report.left+SchoofConstructedChildMeasure.weight report.right=SchoofConstructedChildMeasure.weight node.val)
    (paid : report.cost+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤limit+childPotential node.val)
    (selected : step origin input node=.branched report limit lg rg ranks conserved paid)
    (left right : SchoofPartialRetryWork.Tree (Node p height width))
    (leftRoot : SchoofPartialRetryWork.root left=⟨report.left,lg⟩) (rightRoot : SchoofPartialRetryWork.root right=⟨report.right,rg⟩)
    (leftLaw : SchoofPartialRetryWork.Law nodeWeight nodePotential (nodeBudget origin input) left)
    (rightLaw : SchoofPartialRetryWork.Law nodeWeight nodePotential (nodeBudget origin input) right)
    (fee : Nat) (feeBound : fee≤SEAElkiesEagerAgreementWork.budget input.ell.size) :
    SchoofPartialRetryWork.Law nodeWeight nodePotential (nodeBudget origin input)
      (.branched node (report.cost+fee) (statePotential node.val.context report.state) left right) := by
  refine .branched node _ _ left right leftLaw rightLaw ?_ ?_
  · rw [leftRoot,rightRoot]; exact conserved
  · rw [leftRoot,rightRoot]
    change report.cost+fee+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤
      localBudget (step origin input node)+SEAElkiesEagerAgreementWork.budget input.ell.size+childPotential node.val
    rw [selected]
    change report.cost+fee+statePotential node.val.context report.state+childPotential report.left+childPotential report.right≤
      limit+SEAElkiesEagerAgreementWork.budget input.ell.size+childPotential node.val
    omega

structure Output (origin : Context p height width) (input : Inputs origin) (node : Node p height width) where
  answer : Option Nat
  tree : SchoofPartialRetryWork.Tree (Node p height width)
  root_eq : SchoofPartialRetryWork.root tree=node
  bounded : ∀ value, answer=some value → value < input.ell
  law : SchoofPartialRetryWork.Law nodeWeight nodePotential (nodeBudget origin input) tree
  allVisited : AllVisited tree
  degrees : DegreeBound node.val.context.initial.length tree

noncomputable def execute (origin : Context p height width) (input : Inputs origin) (node : Node p height width) : Output origin input node :=
  match selected : step origin input node with
  | .finished answer state cost limit bounded paid =>
      ⟨answer,.finished node (cost+6) (statePotential node.val.context state),rfl,bounded,
        finished_law origin input node answer state cost limit bounded paid selected,trivial,le_rfl⟩
  | .branched report limit lg rg ranks conserved paid =>
      let leftNode : Node p height width := ⟨report.left,lg⟩
      let rightNode : Node p height width := ⟨report.right,rg⟩
      let left := execute origin input leftNode
      let right := execute origin input rightNode
      let fee := SEAElkiesEagerAgreementWork.firstFee left.answer+SEAElkiesEagerAgreementWork.lastFee left.answer right.answer
      ⟨SEAElkiesEagerAgreementWork.selectDistinct (SEAElkiesEagerAgreementWork.distinctPair left.answer right.answer),
        .branched node (report.cost+fee) (statePotential node.val.context report.state) left.tree right.tree,rfl,
        (by
          intro value returned
          exact left.bounded value ((SEAElkiesEagerAgreementWork.selected_iff left.answer right.answer value).mp returned).1),
        branched_law origin input node report limit lg rg ranks conserved paid selected left.tree right.tree
          left.root_eq right.root_eq left.law right.law fee
          (SEAElkiesEagerAgreementWork.both_fees_bound input.ell input.ell.size le_rfl left.answer right.answer left.bounded right.bounded),
        ⟨left.allVisited,right.allVisited⟩,
        ⟨le_rfl,degree_mono _ _ (smaller_degree report.left node.val ranks.1) left.tree left.degrees,
          degree_mono _ _ (smaller_degree report.right node.val ranks.2) right.tree right.degrees⟩⟩
termination_by nodeRank node
decreasing_by
  all_goals
    dsimp only [nodeRank]
    first | exact ranks.1 | exact ranks.2

theorem answer_equation (origin : Context p height width) (input : Inputs origin) (node : Node p height width) :
    (execute origin input node).answer=
      match step origin input node with
      | .finished answer _ _ _ _ _ => answer
      | .branched report _ lg rg _ _ _ =>
          SEAElkiesEagerAgreementWork.selectDistinct (SEAElkiesEagerAgreementWork.distinctPair
            (execute origin input (⟨report.left,lg⟩ : Node p height width)).answer
            (execute origin input (⟨report.right,rg⟩ : Node p height width)).answer) := by
  rw [execute]
  split
  · rename_i answer state cost limit bounded paid selected
    conv_rhs => rw [selected]
  · rename_i report limit lg rg ranks conserved paid selected
    conv_rhs => rw [selected]

theorem complete_cost (origin : Context p height width) (input : Inputs origin) (node : Node p height width) :
    SchoofPartialRetryWork.work (execute origin input node).tree+
      SchoofPartialRetryWork.retained nodePotential (execute origin input node).tree≤
      SchoofPartialRetryWork.allowance (nodeBudget origin input) (execute origin input node).tree+nodePotential node := by
  simpa only [(execute origin input node).root_eq] using
    SchoofPartialRetryWork.complete_cost nodeWeight nodePotential (nodeBudget origin input) _ (execute origin input node).law

theorem created_bound (origin : Context p height width) (input : Inputs origin) (node : Node p height width) :
    SchoofPartialRetryWork.created (execute origin input node).tree≤2*nodeWeight node-1 := by
  simpa only [(execute origin input node).root_eq] using
    SchoofPartialRetryWork.created_bound nodeWeight nodePotential (nodeBudget origin input) _ (execute origin input node).law

theorem all_children_visited (origin : Context p height width) (input : Inputs origin) (node : Node p height width) :
    SchoofPartialRetryWork.visited (execute origin input node).tree=SchoofPartialRetryWork.created (execute origin input node).tree :=
  all_visited_count _ (execute origin input node).allVisited

theorem visited_bound (origin : Context p height width) (input : Inputs origin) (node : Node p height width) :
    SchoofPartialRetryWork.visited (execute origin input node).tree≤2*nodeWeight node-1 := by
  rw [all_children_visited]
  exact created_bound origin input node

theorem splits_bound (origin : Context p height width) (input : Inputs origin) (node : Node p height width) :
    SchoofPartialRetryWork.splits (execute origin input node).tree≤nodeWeight node-1 := by
  simpa only [(execute origin input node).root_eq] using
    SchoofPartialRetryWork.split_bound nodeWeight nodePotential (nodeBudget origin input) _ (execute origin input node).law

theorem degrees_bound (origin : Context p height width) (input : Inputs origin) (node : Node p height width) :
    DegreeBound node.val.context.initial.length (execute origin input node).tree := (execute origin input node).degrees

theorem returned_bound (origin : Context p height width) (input : Inputs origin) (node : Node p height width)
    (value : Nat) (returned : (execute origin input node).answer=some value) : value < input.ell :=
  (execute origin input node).bounded value returned

theorem uniform_complete_cost (origin : Context p height width) (input : Inputs origin) (node : Node p height width) (bound : Nat)
    (envelope : SchoofPartialRetryWork.Envelope (nodeBudget origin input) bound (execute origin input node).tree) :
    SchoofPartialRetryWork.work (execute origin input node).tree+
      SchoofPartialRetryWork.retained nodePotential (execute origin input node).tree≤(2*nodeWeight node-1)*bound+nodePotential node := by
  simpa only [(execute origin input node).root_eq] using
    SchoofPartialRetryWork.uniform_complete_cost nodeWeight nodePotential (nodeBudget origin input) bound _ (execute origin input node).law envelope

end Cryptopals.SEAElkiesEagerRetryWork
