import SchoofInitialRetryStep
import SchoofRetryResumeWork

set_option autoImplicit false

/-! Complete first-entry/retry work with no repeated checks or child
construction. Its common descendant envelope is derived, and the price
of the first entry occurs only once in the final inequality. -/
namespace Cryptopals.SchoofInitialRetryWork

open SchoofPointRuntime SchoofWholeNormSplitWork SchoofGeneratedRetryWork
open SchoofRetainedRetryStep SchoofPartialRetryWork

variable {p height width : Nat} [Fact (Nat.Prime p)]

def firstPrice (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) : Nat :=
  SchoofInitialRetryStep.visitBudget origin input node.val+SchoofRetryUniformBudget.splitEnvelope origin node.val.context+
    SchoofRetryResultWork.controlBudget input.indexBits

theorem first_bound (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) :
    localBudget (SchoofInitialRetryStep.execute origin input node.val node.property)+SchoofRetryResultWork.controlBudget input.indexBits≤
      firstPrice origin input node := by
  unfold SchoofInitialRetryStep.execute
  dsimp only
  split
  · change SchoofInitialRetryStep.visitBudget origin input node.val+_≤_
    unfold firstPrice
    omega
  · rename_i value observed
    have bound := SchoofRetryUniformBudget.reached_bound origin node.val node.property value (SchoofInitialRetryStep.visit origin input node.val node.property).state
      (SchoofInitialRetryStep.failure origin input node.val node.property value observed)
    change SchoofInitialRetryStep.visitBudget origin input node.val+_+_≤_
    unfold firstPrice
    omega

noncomputable def execute (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) :=
  SchoofRetryResumeWork.execute origin input node (SchoofInitialRetryStep.execute origin input node.val node.property)

theorem complete_cost (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) :
    work (execute origin input node).tree+retained nodePotential (execute origin input node).tree≤
      firstPrice origin input node+(2*nodeWeight node-2)*SchoofRetryUniformBudget.uniformBudget origin input+nodePotential node := by
  have paid := (execute origin input node).paid
  have bound := first_bound origin input node
  omega

theorem unsigned_complete_cost (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (unsigned : node.val.prepared.root=none) :
    work (execute origin input node).tree+retained nodePotential (execute origin input node).tree≤
      firstPrice origin input node+(4*node.val.context.initial.length-2)*SchoofRetryUniformBudget.uniformBudget origin input+nodePotential node := by
  have weight : nodeWeight node=2*node.val.context.initial.length := by
    simp only [nodeWeight,SchoofConstructedChildMeasure.weight,unsigned,SchoofPreparedRootTransport.component_weight,Option.isNone_none,ite_true]
    omega
  simpa only [weight,← Nat.mul_assoc,show 2*2=4 from rfl] using complete_cost origin input node

theorem returned_bound (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (value : Nat) (returned : (execute origin input node).answer=some value) : value< input.ell :=
  (execute origin input node).bounded value returned

end Cryptopals.SchoofInitialRetryWork
