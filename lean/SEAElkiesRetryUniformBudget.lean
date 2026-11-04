import SEAElkiesEagerRetryWork
import SchoofRetryUniformBudget

set_option autoImplicit false
set_option Elab.async false

/-! A complete original-parameter retry budget. Every node's actual
visit/split cost is bounded by a finite degree/host maximum at the fixed
input height and width. Both reducer policies and every failed branch are
included; no successful trace or descendant-price premise remains. -/
namespace Cryptopals.SEAElkiesRetryUniformBudget

open SchoofPointRuntime SEAElkiesRetainedRetryStep SEAElkiesEagerTreeWork

variable {p height width : Nat} [Fact (Nat.Prime p)]

omit [Fact (Nat.Prime p)] in
theorem kernel_congr (first second : Context p height width) (degree : first.initial.length=second.initial.length)
    (low : List Int) (leading : Int) :
    SEAElkiesKernelPointWork.budget first low leading=SEAElkiesKernelPointWork.budget second low leading := by
  simp only [SEAElkiesKernelPointWork.budget,SEAElkiesKernelLoopWork.budget,SEAElkiesKernelRowWork.budget,degree]

omit [Fact (Nat.Prime p)] in
theorem row_congr (first second : Context p height width) (degree : first.initial.length=second.initial.length)
    (low : List Int) (leading : Int) (bits count counterBits : Nat) :
    SEAElkiesSignedRowWork.genericBudget first low leading bits count counterBits=
      SEAElkiesSignedRowWork.genericBudget second low leading bits count counterBits := by
  simp only [SEAElkiesSignedRowWork.genericBudget,kernel_congr first second degree,
    SEAElkiesSignedRowWork.continuedBudget,SEAElkiesSignedComparisonsWork.budget,
    SEAElkiesSignedNegativeWork.budget,SEAElkiesSignedNegativeWork.compareBudget,
    SchoofRetryBudgetShape.equality_congr first second degree]

omit [Fact (Nat.Prime p)] in
theorem selection_congr (first second : Context p height width) (degree : first.initial.length=second.initial.length)
    (host : first.csharp=second.csharp) (ell : Nat) (low : List Int) (leading : Int) :
    SEAElkiesScanSelection.budget first ell low leading=SEAElkiesScanSelection.budget second ell low leading := by
  simp only [SEAElkiesScanSelection.budget,SEAElkiesScanBudget.completeBudget,SEAElkiesScanBudget.uniformBudget,
    row_congr first second degree,SchoofRetryBudgetShape.host_add_congr first second degree host]

omit [Fact (Nat.Prime p)] in
theorem image_congr (first second : Context p height width) (degree : first.initial.length=second.initial.length)
    (host : first.csharp=second.csharp) : SEAElkiesRetainedImageWork.budget first=SEAElkiesRetainedImageWork.budget second := by
  simp only [SEAElkiesRetainedImageWork.budget,degree,host]

def visitPrice (origin : Context p height width) (input : Inputs origin) (ctx : Context p height width) : Nat :=
  let localInput := rebase origin ctx input
  let q := SEAElkiesRetainedScanWork.queries ctx localInput
  SEAElkiesRetainedScanWork.budget ctx localInput+q*queryBudget ctx q

omit [Fact (Nat.Prime p)] in
theorem visit_congr (origin first second : Context p height width) (input : Inputs origin)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp) :
    visitPrice origin input first=visitPrice origin input second := by
  simp only [visitPrice,SEAElkiesRetainedScanWork.budget,rebase,SEAElkiesRetainedScanWork.queries,
    image_congr first second degree host,selection_congr first second degree host,queryBudget,degree]

def parentPrice (origin : Context p height width) (input : Inputs origin) (ctx : Context p height width) : Nat :=
  visitPrice origin input ctx+SchoofRetryUniformBudget.splitEnvelope origin ctx+SEAElkiesEagerAgreementWork.budget input.ell.size

theorem parent_shape (origin : Context p height width) (input : Inputs origin) (first second : Context p height width)
    (degree : first.initial.length=second.initial.length) (host : first.csharp=second.csharp) :
    parentPrice origin input first=parentPrice origin input second := by
  simp only [parentPrice,visit_congr origin first second input degree host,SchoofRetryUniformBudget.split_shape origin first second degree]

def uniformBudget (origin : Context p height width) (input : Inputs origin) : Nat :=
  SchoofFiniteBudgetCap.cap origin (parentPrice origin input)

theorem node_parent_bound (origin : Context p height width) (input : Inputs origin) (node : Node p height width) :
    nodeBudget origin input node≤parentPrice origin input node.val.context := by
  unfold nodeBudget step SEAElkiesRetainedRetryStep.execute
  dsimp only
  split
  · change visitBudget origin input node.val+_≤_
    unfold parentPrice visitBudget visitPrice
    omega
  · rename_i value observed
    have split := SchoofRetryUniformBudget.reached_bound origin node.val node.property value (visit origin input node.val).state
      (failure origin input node.val node.property value observed)
    change visitBudget origin input node.val+_+_≤_
    unfold parentPrice visitBudget visitPrice
    omega

theorem node_uniform_bound (origin : Context p height width) (input : Inputs origin) (node : Node p height width) :
    nodeBudget origin input node≤uniformBudget origin input :=
  (node_parent_bound origin input node).trans
    (SchoofFiniteBudgetCap.context_bound origin (parentPrice origin input) (parent_shape origin input) node.val.context)

theorem tree_envelope (origin : Context p height width) (input : Inputs origin)
    (tree : SchoofPartialRetryWork.Tree (Node p height width)) :
    SchoofPartialRetryWork.Envelope (nodeBudget origin input) (uniformBudget origin input) tree := by
  induction tree with
  | waiting => trivial
  | finished node fee saved => exact node_uniform_bound origin input node
  | branched node fee saved left right ihl ihr => exact ⟨node_uniform_bound origin input node,ihl,ihr⟩

theorem complete_cost (origin : Context p height width) (input : Inputs origin) (node : Node p height width) :
    SchoofPartialRetryWork.work (SEAElkiesEagerRetryWork.execute origin input node).tree+
      SchoofPartialRetryWork.retained nodePotential (SEAElkiesEagerRetryWork.execute origin input node).tree≤
      (2*nodeWeight node-1)*uniformBudget origin input+nodePotential node :=
  SEAElkiesEagerRetryWork.uniform_complete_cost origin input node (uniformBudget origin input) (tree_envelope origin input _)

theorem unsigned_complete_cost (origin : Context p height width) (input : Inputs origin) (node : Node p height width)
    (unsigned : node.val.prepared.root=none) :
    SchoofPartialRetryWork.work (SEAElkiesEagerRetryWork.execute origin input node).tree+
      SchoofPartialRetryWork.retained nodePotential (SEAElkiesEagerRetryWork.execute origin input node).tree≤
      (4*node.val.context.initial.length-1)*uniformBudget origin input+nodePotential node := by
  have weight : nodeWeight node=2*node.val.context.initial.length := by
    simp only [nodeWeight,SchoofConstructedChildMeasure.weight,unsigned,SchoofPreparedRootTransport.component_weight,
      Option.isNone_none,ite_true]
    omega
  simpa only [weight,← Nat.mul_assoc,show 2*2=4 from rfl] using complete_cost origin input node

end Cryptopals.SEAElkiesRetryUniformBudget
