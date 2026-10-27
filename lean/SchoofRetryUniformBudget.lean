import SchoofRetryBudgetShape
import SchoofFiniteBudgetCap

set_option autoImplicit false

/-! An explicit common price for every generated retry node. The maximum
is taken over the fixed input width and both host policies, so it remains
valid across the degree-96 reducer switch. Both factor constructors and
both whole-norm branches are included. No descendant-cost assumption is
left for the caller of the final tree bound. -/
namespace Cryptopals.SchoofRetryUniformBudget

open SchoofPointRuntime SchoofWholeNormSplitWork SchoofGeneratedRetryWork

variable {p height width : Nat} [Fact (Nat.Prime p)]

def constructorPrice (ctx : Context p height width) : Nat :=
  SchoofModulusConstructionWork.budget ctx.csharp height width+
    SchoofPreparedStartContracts.initialBudget ctx+8

omit [Fact (Nat.Prime p)] in
theorem constructor_shape (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp) :
    constructorPrice first=constructorPrice second := by
  simp only [constructorPrice,host,SchoofRetryBudgetShape.initialization_congr first second degree host]

def constructorCap (origin : Context p height width) : Nat :=
  SchoofFiniteBudgetCap.cap origin constructorPrice

theorem constructor_bound (origin ctx : Context p height width) (raw : SchoofFactorChildConstruction.Input p height width) :
    SchoofFactorChildConstruction.budget ctx raw≤constructorCap origin := by
  have bound := SchoofFiniteBudgetCap.context_bound origin constructorPrice constructor_shape
    (SchoofFactorChildConstruction.childContext ctx raw)
  exact bound

theorem sign_children_bound (origin ctx : Context p height width) (room : ctx.initial.length+1≤width) :
    SchoofSignChildConstruction.budget ctx room≤2*constructorCap origin+8 := by
  have bound := constructor_bound origin ctx (SchoofSignChildConstruction.modulusInput ctx room)
  unfold SchoofSignChildConstruction.budget
  omega

def splitEnvelope (origin ctx : Context p height width) : Nat :=
  SchoofSplitGcdPrefix.budget ctx+SchoofCoefficientGcdWork.budget ctx+
    SchoofFactorValidationWork.budget height ctx.initial.length+
    SchoofSignRootValidation.budget ctx+2*constructorCap origin+26

theorem proper_bound (origin ctx : Context p height width) (value : SchoofPairProductWork.Value)
    (nonunit : SchoofComputedFactor.factor ctx (SchoofProperSplitWork.norm ctx value)≠[1])
    (proper : SchoofComputedFactor.factor ctx (SchoofProperSplitWork.norm ctx value)≠ctx.initial++[1]) :
    SchoofProperSplitWork.budget ctx value nonunit proper≤splitEnvelope origin ctx := by
  have left := constructor_bound origin ctx (SchoofFactorChildConstruction.left ctx (SchoofProperSplitWork.norm ctx value) nonunit proper)
  have right := constructor_bound origin ctx (SchoofFactorChildConstruction.right ctx (SchoofProperSplitWork.norm ctx value) nonunit proper)
  unfold SchoofProperSplitWork.budget splitEnvelope
  omega

theorem whole_bound (origin ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : SchoofPairProductWork.Value) (state : Runtime) (domain : Domain ctx value state) :
    SchoofWholeNormSplitWork.budget ctx room value state domain≤splitEnvelope origin ctx := by
  unfold SchoofWholeNormSplitWork.budget
  split
  · have signs := sign_children_bound origin ctx room
    unfold splitEnvelope
    omega
  · rename_i nonunit
    have left := constructor_bound origin ctx (SchoofFactorChildConstruction.left ctx value.2 nonunit (proper_y ctx value state domain))
    have right := constructor_bound origin ctx (SchoofFactorChildConstruction.right ctx value.2 nonunit (proper_y ctx value state domain))
    unfold splitEnvelope
    omega

theorem reached_bound (origin : Context p height width) (child : Child p height width)
    (good : SchoofRetryNodeDomain.Good child) (value : SchoofPairProductWork.Value) (state : Runtime)
    (failure : SchoofReachedSplitReport.Failure child value state) :
    SchoofReachedSplitReport.budget child good value state failure≤splitEnvelope origin child.context := by
  unfold SchoofReachedSplitReport.budget
  split
  · exact whole_bound origin child.context good.built.2.2 value state _
  · exact proper_bound origin child.context value _ _

theorem split_shape (origin first second : Context p height width)
    (degree : first.initial.length=second.initial.length) : splitEnvelope origin first=splitEnvelope origin second := by
  simp only [splitEnvelope,SchoofRetryBudgetShape.prefix_congr first second degree,
    SchoofRetryBudgetShape.coefficient_congr first second degree,SchoofRetryBudgetShape.signs_congr first second degree,degree]

def parentPrice (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (ctx : Context p height width) : Nat :=
  SchoofRetainedAttemptWork.freshBudget ctx (SchoofRetainedRetryStep.rebase origin ctx input)+
    splitEnvelope origin ctx+SchoofRetryResultWork.controlBudget input.indexBits

theorem parent_shape (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (first second : Context p height width) (degree : first.initial.length=second.initial.length)
    (host : first.csharp=second.csharp) : parentPrice origin input first=parentPrice origin input second := by
  simp only [parentPrice,SchoofRetryBudgetShape.visit_congr origin first second input degree host,split_shape origin first second degree]

def uniformBudget (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin) : Nat :=
  SchoofFiniteBudgetCap.cap origin (parentPrice origin input)

theorem node_parent_bound (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) : nodeBudget origin input node≤parentPrice origin input node.val.context := by
  unfold nodeBudget step SchoofRetainedRetryStep.execute
  dsimp only
  split
  · change SchoofRetainedRetryStep.visitBudget origin input node.val+_≤_
    unfold parentPrice SchoofRetainedRetryStep.visitBudget
    omega
  · rename_i value observed
    have bound := reached_bound origin node.val node.property value (SchoofRetainedRetryStep.visit origin input node.val).state
      (SchoofRetainedRetryStep.failure origin input node.val node.property value observed)
    change SchoofRetainedRetryStep.visitBudget origin input node.val+_+_≤_
    unfold parentPrice SchoofRetainedRetryStep.visitBudget
    omega

theorem node_uniform_bound (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) : nodeBudget origin input node≤uniformBudget origin input :=
  (node_parent_bound origin input node).trans
    (SchoofFiniteBudgetCap.context_bound origin (parentPrice origin input) (parent_shape origin input) node.val.context)

theorem tree_envelope (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (tree : SchoofPartialRetryWork.Tree (Node p height width)) :
    SchoofPartialRetryWork.Envelope (nodeBudget origin input) (uniformBudget origin input) tree := by
  induction tree with
  | waiting => trivial
  | finished node fee saved => exact node_uniform_bound origin input node
  | branched node fee saved left right ihl ihr => exact ⟨node_uniform_bound origin input node,ihl,ihr⟩

theorem complete_cost (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) :
    SchoofPartialRetryWork.work (execute origin input node).tree+
      SchoofPartialRetryWork.retained nodePotential (execute origin input node).tree≤
      (2*nodeWeight node-1)*uniformBudget origin input+nodePotential node :=
  uniform_complete_cost origin input node (uniformBudget origin input) (tree_envelope origin input _)

theorem unsigned_complete_cost (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (node : Node p height width) (unsigned : node.val.prepared.root=none) :
    SchoofPartialRetryWork.work (execute origin input node).tree+
      SchoofPartialRetryWork.retained nodePotential (execute origin input node).tree≤
      (4*node.val.context.initial.length-1)*uniformBudget origin input+nodePotential node := by
  have weight : nodeWeight node=2*node.val.context.initial.length := by
    simp only [nodeWeight,SchoofConstructedChildMeasure.weight,unsigned,SchoofPreparedRootTransport.component_weight,
      Option.isNone_none,ite_true]
    omega
  simpa only [weight,← Nat.mul_assoc,show 2*2=4 from rfl] using complete_cost origin input node

end Cryptopals.SchoofRetryUniformBudget
