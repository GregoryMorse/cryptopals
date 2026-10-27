import SchoofInitializedRetryWork

set_option autoImplicit false

/-! Raw nonmonic input through complete first-entry and retry work.
Normalization and initialization occur in the single constructor already
proved for both hosts. Root array width remains the original global
width even when the normalized polynomial has smaller degree. -/
namespace Cryptopals.SchoofRawRetryWork

open SchoofPointRuntime SchoofWholeNormSplitWork SchoofGeneratedRetryWork
open SchoofFixedCanonicalArrays SchoofPartialRetryWork SchoofFactorChildConstruction

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def initialNode (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (raw : Input p height width) (root : Option (List Int))
    (rootBound : ∀ stored, root=some stored → SchoofSignedProductWork.Bounded height width stored)
    (rootLaw : ∀ stored, root=some stored → SchoofConstructedFrobeniusWork.RootLaw p (childContext origin raw).initial origin.cubic stored)
    (squarefree : Squarefree (denote p ((childContext origin raw).initial++[1]))) (two : (2 : ZMod p)≠0)
    (cubicUnit : IsCoprime (denote p ((childContext origin raw).initial++[1])) (denote p origin.cubic)) : Node p height width :=
  SchoofInitializedRetryWork.node (childContext origin raw) (SchoofRetainedRetryStep.rebase origin (childContext origin raw) input)
    root rootBound rootLaw (SchoofSignChildConstruction.child_room origin raw) squarefree two cubicUnit

theorem complete_cost (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (raw : Input p height width) (root : Option (List Int))
    (rootBound : ∀ stored, root=some stored → SchoofSignedProductWork.Bounded height width stored)
    (rootLaw : ∀ stored, root=some stored → SchoofConstructedFrobeniusWork.RootLaw p (childContext origin raw).initial origin.cubic stored)
    (squarefree : Squarefree (denote p ((childContext origin raw).initial++[1]))) (two : (2 : ZMod p)≠0)
    (cubicUnit : IsCoprime (denote p ((childContext origin raw).initial++[1])) (denote p origin.cubic)) :
    let initial := initialNode origin input raw root rootBound rootLaw squarefree two cubicUnit
    let actual := SchoofInitialRetryWork.execute origin input initial
    cost origin raw input.a root+work actual.tree+retained nodePotential actual.tree≤
      budget origin raw+SchoofInitialRetryWork.firstPrice origin input initial+
        (2*nodeWeight initial-2)*SchoofRetryUniformBudget.uniformBudget origin input := by
  dsimp only
  let initial := initialNode origin input raw root rootBound rootLaw squarefree two cubicUnit
  have constructor := SchoofFactorChildConstruction.complete_cost origin raw input.wide input.a
    (input.aBound.2 input.a (by simp)) root rootBound
  have later := SchoofInitialRetryWork.complete_cost origin input initial
  change cost origin raw input.a root+nodePotential initial≤budget origin raw at constructor
  dsimp only [initial] at constructor later
  omega

theorem unsigned_complete_cost (origin : Context p height width) (input : SchoofRetainedAttemptWork.Inputs origin)
    (raw : Input p height width)
    (rootBound : ∀ stored, (none : Option (List Int))=some stored → SchoofSignedProductWork.Bounded height width stored)
    (rootLaw : ∀ stored, (none : Option (List Int))=some stored → SchoofConstructedFrobeniusWork.RootLaw p (childContext origin raw).initial origin.cubic stored)
    (squarefree : Squarefree (denote p ((childContext origin raw).initial++[1]))) (two : (2 : ZMod p)≠0)
    (cubicUnit : IsCoprime (denote p ((childContext origin raw).initial++[1])) (denote p origin.cubic)) :
    let initial := initialNode origin input raw none rootBound rootLaw squarefree two cubicUnit
    let actual := SchoofInitialRetryWork.execute origin input initial
    cost origin raw input.a none+work actual.tree+retained nodePotential actual.tree≤
      budget origin raw+SchoofInitialRetryWork.firstPrice origin input initial+
        (4*(raw.values.length-1)-2)*SchoofRetryUniformBudget.uniformBudget origin input := by
  have weight : nodeWeight (initialNode origin input raw none rootBound rootLaw squarefree two cubicUnit)=2*(raw.values.length-1) := by
    change SchoofSplitComplexity.weight (SchoofPreparedRootTransport.component (childContext origin raw)
      (SchoofPreparedStartContracts.initializeValues (childContext origin raw) input.a none).root)=_
    rw [SchoofPreparedRootTransport.prepared_weight,SchoofPreparedRootTransport.component_weight,child_degree]
    simp only [Option.isNone_none,ite_true]
    omega
  simpa only [weight,← Nat.mul_assoc,show 2*2=4 from rfl] using
    complete_cost origin input raw none rootBound rootLaw squarefree two cubicUnit

end Cryptopals.SchoofRawRetryWork
