import SchoofFactorChildConstruction

set_option autoImplicit false

/-! Compose the actual norm-factor branch from a retained parent runtime.
Norm recomputation, plain gcd, both validations and both fresh children
are paid once, retaining the parent's caches and both children's cubic
potentials. The later recursive traces do not repeat these constructors. -/
namespace Cryptopals.SchoofProperSplitWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofPointRuntime SchoofUnitCacheLookupWork

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def norm (ctx : Context p height width) (value : Value) : List Int :=
  SchoofPairNormWork.manual p ctx.initial ctx.cubic value

theorem source_factor (ctx : Context p height width) (value : Value) (state : Runtime) (valid : Valid ctx state) :
    (SchoofSplitGcdPrefix.execute ctx value state).common=SchoofComputedFactor.factor ctx (norm ctx value) :=
  SchoofSplitGcdPrefix.common_reference ctx value state valid

theorem proper_details (ctx : Context p height width) (value : Value) (state : Runtime) (valid : Valid ctx state)
    (proper : (SchoofSplitGcdPrefix.execute ctx value state).kind=.proper) :
    SchoofComputedFactor.factor ctx (norm ctx value)≠[1] ∧
      SchoofComputedFactor.factor ctx (norm ctx value)≠ctx.initial++[1] := by
  rw [← source_factor ctx value state valid]
  rw [(SchoofSplitGcdPrefix.fields ctx value state).2.1]
  unfold SchoofSplitGcdPrefix.execute at proper
  dsimp only at proper
  split at proper
  · cases proper
  · split at proper
    · cases proper
    · exact ⟨by assumption,by assumption⟩

theorem children_generated (ctx : Context p height width) (value : Value)
    (nonunit : SchoofComputedFactor.factor ctx (norm ctx value)≠[1])
    (proper : SchoofComputedFactor.factor ctx (norm ctx value)≠ctx.initial++[1]) (wide : 2≤width)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ stored, root=some stored → Bounded height width stored) :
    let l := SchoofFactorChildConstruction.left ctx (norm ctx value) nonunit proper
    let r := SchoofFactorChildConstruction.right ctx (norm ctx value) nonunit proper
    SchoofPreparedStartContracts.Generated (SchoofFactorChildConstruction.childContext ctx l)
      (SchoofFactorChildConstruction.prepared ctx l a root) ∧
    SchoofPreparedStartContracts.Generated (SchoofFactorChildConstruction.childContext ctx r)
      (SchoofFactorChildConstruction.prepared ctx r a root) :=
  ⟨SchoofFactorChildConstruction.prepared_generated ctx _ wide a aBound root rootBound,
    SchoofFactorChildConstruction.prepared_generated ctx _ wide a aBound root rootBound⟩

theorem children_accept (ctx : Context p height width) (value : Value)
    (nonunit : SchoofComputedFactor.factor ctx (norm ctx value)≠[1])
    (proper : SchoofComputedFactor.factor ctx (norm ctx value)≠ctx.initial++[1])
    (a : Int) (root : Option (List Int))
    (rootLaw : ∀ stored, root=some stored → SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic stored) :
    (SchoofFactorChildConstruction.prepared ctx (SchoofFactorChildConstruction.left ctx (norm ctx value) nonunit proper) a root).accepted=true ∧
    (SchoofFactorChildConstruction.prepared ctx (SchoofFactorChildConstruction.right ctx (norm ctx value) nonunit proper) a root).accepted=true :=
  ⟨SchoofFactorChildConstruction.prepared_acceptance ctx _ (SchoofFactorChildConstruction.both_divide ctx _ nonunit proper).1 a root rootLaw,
    SchoofFactorChildConstruction.prepared_acceptance ctx _ (SchoofFactorChildConstruction.both_divide ctx _ nonunit proper).2 a root rootLaw⟩

noncomputable def cost (ctx : Context p height width) (value : Value) (state : Runtime)
    (nonunit : SchoofComputedFactor.factor ctx (norm ctx value)≠[1])
    (proper : SchoofComputedFactor.factor ctx (norm ctx value)≠ctx.initial++[1]) (a : Int) (root : Option (List Int)) : Nat :=
  (SchoofSplitGcdPrefix.execute ctx value state).cost+SchoofFactorValidationWork.cost ctx (norm ctx value) nonunit proper+
    SchoofFactorChildConstruction.cost ctx (SchoofFactorChildConstruction.left ctx (norm ctx value) nonunit proper) a root+
    SchoofFactorChildConstruction.cost ctx (SchoofFactorChildConstruction.right ctx (norm ctx value) nonunit proper) a root+4

noncomputable def budget (ctx : Context p height width) (value : Value)
    (nonunit : SchoofComputedFactor.factor ctx (norm ctx value)≠[1])
    (proper : SchoofComputedFactor.factor ctx (norm ctx value)≠ctx.initial++[1]) : Nat :=
  SchoofSplitGcdPrefix.budget ctx+SchoofFactorValidationWork.budget height ctx.initial.length+
    SchoofFactorChildConstruction.budget ctx (SchoofFactorChildConstruction.left ctx (norm ctx value) nonunit proper)+
    SchoofFactorChildConstruction.budget ctx (SchoofFactorChildConstruction.right ctx (norm ctx value) nonunit proper)+4

theorem complete_cost (ctx : Context p height width) (value : Value) (good : GoodValue p height width value)
    (state : Runtime) (valid : Valid ctx state)
    (nonunit : SchoofComputedFactor.factor ctx (norm ctx value)≠[1])
    (proper : SchoofComputedFactor.factor ctx (norm ctx value)≠ctx.initial++[1]) (wide : 2≤width)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ stored, root=some stored → Bounded height width stored) :
    let l := SchoofFactorChildConstruction.left ctx (norm ctx value) nonunit proper
    let r := SchoofFactorChildConstruction.right ctx (norm ctx value) nonunit proper
    cost ctx value state nonunit proper a root+statePotential ctx (SchoofSplitGcdPrefix.execute ctx value state).state+
      SchoofCubicCacheWork.potential height (SchoofFactorChildConstruction.childContext ctx l).initial.length width
        (SchoofFactorChildConstruction.prepared ctx l a root).state+
      SchoofCubicCacheWork.potential height (SchoofFactorChildConstruction.childContext ctx r).initial.length width
        (SchoofFactorChildConstruction.prepared ctx r a root).state≤
      budget ctx value nonunit proper+statePotential ctx state := by
  have prefixWork := SchoofSplitGcdPrefix.complete_cost ctx value good state valid
  have factor := SchoofFactorValidationWork.complete_cost ctx (norm ctx value)
    (SchoofNormQuotientModel.norm_reduced ctx value).1 (SchoofNormQuotientModel.norm_reduced ctx value).2 nonunit proper
  have children := SchoofFactorChildConstruction.both_construction_work ctx (norm ctx value) nonunit proper wide a aBound root rootBound
  dsimp only
  unfold cost budget
  dsimp only at children
  omega

theorem parent_runtime_preserved (ctx : Context p height width) (value : Value) (good : GoodValue p height width value)
    (state : Runtime) (valid : Valid ctx state) :
    Valid ctx (SchoofSplitGcdPrefix.execute ctx value state).state ∧
      (SchoofSplitGcdPrefix.execute ctx value state).state.units=state.units :=
  ⟨SchoofSplitGcdPrefix.runtime_valid ctx value good state valid,SchoofSplitGcdPrefix.unit_cache_preserved ctx value state⟩

theorem children_fresh_units (ctx : Context p height width) (value : Value)
    (nonunit : SchoofComputedFactor.factor ctx (norm ctx value)≠[1])
    (proper : SchoofComputedFactor.factor ctx (norm ctx value)≠ctx.initial++[1]) (a : Int) (root : Option (List Int)) :
    let l := SchoofFactorChildConstruction.prepared ctx (SchoofFactorChildConstruction.left ctx (norm ctx value) nonunit proper) a root
    let r := SchoofFactorChildConstruction.prepared ctx (SchoofFactorChildConstruction.right ctx (norm ctx value) nonunit proper) a root
    (⟨l.state,[]⟩ : Runtime).units=[] ∧ (⟨r.state,[]⟩ : Runtime).units=[] := ⟨rfl,rfl⟩

theorem signed_failed_branch (ctx : Context p height width) (value : Value)
    (reduced : SchoofReducedTraceOperands.ReducedValue p ctx.initial.length value)
    (constant : SchoofSignedTraceOperands.Constant value)
    (squarefree : Squarefree (SchoofFixedCanonicalArrays.denote p (ctx.initial++[1])))
    (state : Runtime) (valid : Valid ctx state) (failed : uncached ctx value=none) :
    SchoofComputedFactor.factor ctx (norm ctx value)≠[1] ∧
      SchoofComputedFactor.factor ctx (norm ctx value)≠ctx.initial++[1] :=
  proper_details ctx value state valid
    (SchoofSignedSplitRefinement.signed_failed_proper ctx value reduced constant squarefree state valid failed)

end Cryptopals.SchoofProperSplitWork
