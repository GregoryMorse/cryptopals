import SchoofInitialRetryWork

set_option autoImplicit false

/-! Construct the initial node once from bounded raw ordinate data and
derive its domain. Initialization is paid once against its cache
potential; all descendants consume the already constructed children.
The normalized-context entry is separated from raw modulus construction. -/
namespace Cryptopals.SchoofInitializedRetryWork

open SchoofPointRuntime SchoofWholeNormSplitWork SchoofGeneratedRetryWork
open SchoofPreparedStartContracts SchoofFixedCanonicalArrays SchoofPartialRetryWork

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def node (ctx : Context p height width) (input : SchoofRetainedAttemptWork.Inputs ctx)
    (root : Option (List Int)) (rootBound : ∀ raw, root=some raw → SchoofSignedProductWork.Bounded height width raw)
    (rootLaw : ∀ raw, root=some raw → SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic raw)
    (room : ctx.initial.length+1≤width) (squarefree : Squarefree (denote p (ctx.initial++[1])))
    (two : (2 : ZMod p)≠0) (cubicUnit : IsCoprime (denote p (ctx.initial++[1])) (denote p ctx.cubic)) : Node p height width :=
  let aBound := input.aBound.2 input.a (by simp)
  ⟨⟨ctx,initializeValues ctx input.a root⟩,
    ⟨⟨initialization_contracts ctx input.wide input.a aBound root rootBound,
      (SchoofConstructedPointAttempt.initialization_guard_iff ctx input.a root).mpr (Or.inr rootLaw),room⟩,
      squarefree,two,cubicUnit,SchoofPreparedRootTransport.stored_root_law ctx input.a root rootLaw⟩⟩

theorem initialization_paid (ctx : Context p height width) (input : SchoofRetainedAttemptWork.Inputs ctx)
    (root : Option (List Int)) (rootBound : ∀ raw, root=some raw → SchoofSignedProductWork.Bounded height width raw) :
    (initializeValues ctx input.a root).cost+
      SchoofCubicCacheWork.potential height ctx.initial.length width (initializeValues ctx input.a root).state≤ initialBudget ctx :=
  initialization_work ctx input.wide input.a (input.aBound.2 input.a (by simp)) root rootBound

theorem complete_cost (ctx : Context p height width) (input : SchoofRetainedAttemptWork.Inputs ctx)
    (root : Option (List Int)) (rootBound : ∀ raw, root=some raw → SchoofSignedProductWork.Bounded height width raw)
    (rootLaw : ∀ raw, root=some raw → SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic raw)
    (room : ctx.initial.length+1≤width) (squarefree : Squarefree (denote p (ctx.initial++[1])))
    (two : (2 : ZMod p)≠0) (cubicUnit : IsCoprime (denote p (ctx.initial++[1])) (denote p ctx.cubic)) :
    let initial := node ctx input root rootBound rootLaw room squarefree two cubicUnit
    let actual := SchoofInitialRetryWork.execute ctx input initial
    (initializeValues ctx input.a root).cost+work actual.tree+retained nodePotential actual.tree≤
      initialBudget ctx+SchoofInitialRetryWork.firstPrice ctx input initial+
        (2*nodeWeight initial-2)*SchoofRetryUniformBudget.uniformBudget ctx input := by
  dsimp only
  let initial := node ctx input root rootBound rootLaw room squarefree two cubicUnit
  have first := initialization_paid ctx input root rootBound
  have later := SchoofInitialRetryWork.complete_cost ctx input initial
  change (initializeValues ctx input.a root).cost+nodePotential initial≤ initialBudget ctx at first
  dsimp only [initial] at first later
  omega

theorem unsigned_weight (ctx : Context p height width) (input : SchoofRetainedAttemptWork.Inputs ctx)
    (rootBound : ∀ raw, (none : Option (List Int))=some raw → SchoofSignedProductWork.Bounded height width raw)
    (rootLaw : ∀ raw, (none : Option (List Int))=some raw → SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic raw)
    (room : ctx.initial.length+1≤width) (squarefree : Squarefree (denote p (ctx.initial++[1])))
    (two : (2 : ZMod p)≠0) (cubicUnit : IsCoprime (denote p (ctx.initial++[1])) (denote p ctx.cubic)) :
    nodeWeight (node ctx input none rootBound rootLaw room squarefree two cubicUnit)=2*ctx.initial.length := by
  change SchoofSplitComplexity.weight (SchoofPreparedRootTransport.component ctx (initializeValues ctx input.a none).root)=_
  rw [SchoofPreparedRootTransport.prepared_weight,SchoofPreparedRootTransport.component_weight]
  simp only [Option.isNone_none,ite_true]
  omega

end Cryptopals.SchoofInitializedRetryWork
