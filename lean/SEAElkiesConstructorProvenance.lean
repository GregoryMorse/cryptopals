import SEAElkiesInitialDomain

set_option autoImplicit false
set_option Elab.async false

/-! A retained Python image reads the cubic prepared by its constructor.
General cache correctness permits an empty cache, so presence must come
from actual construction. Both computed split children have that presence
and retain the parent's host policy and original cubic. -/
namespace Cryptopals.SEAElkiesConstructorProvenance

open SchoofPointRuntime SchoofWholeNormSplitWork SchoofPreparedStartContracts

variable {p height width : Nat} [Fact (Nat.Prime p)]

def Ready (child : Child p height width) : Prop :=
  child.context.csharp=false → child.prepared.state.cubic.isSome=true

omit [Fact (Nat.Prime p)] in
theorem initialized (ctx : Context p height width) (a : Int) (root : Option (List Int)) :
    Ready (⟨ctx,initializeValues ctx a root⟩ : Child p height width) := by
  intro host
  change (SchoofPreparedInitializationWork.execute ctx.csharp p ctx.initial ctx.cubic a root).state.cubic.isSome=true
  rw [host]
  exact SchoofConstructedFrobeniusWork.eager_cubic_ready p ctx.initial ctx.cubic a root

theorem build_ready (ctx : Context p height width) (raw : SchoofFactorChildConstruction.Input p height width)
    (a : Int) (root : Option (List Int)) : Ready (build ctx raw a root) :=
  initialized (SchoofFactorChildConstruction.childContext ctx raw) a root

theorem build_fields (ctx : Context p height width) (raw : SchoofFactorChildConstruction.Input p height width)
    (a : Int) (root : Option (List Int)) :
    (build ctx raw a root).context.csharp=ctx.csharp ∧ (build ctx raw a root).context.cubic=ctx.cubic := ⟨rfl,rfl⟩

theorem whole_ready (ctx : Context p height width) (room : ctx.initial.length+1 ≤ width)
    (value : SchoofPairProductWork.Value) (state : Runtime) (domain : Domain ctx value state) (a : Int) :
    Ready (SchoofWholeNormSplitWork.execute ctx room value state domain a).left ∧
      Ready (SchoofWholeNormSplitWork.execute ctx room value state domain a).right := by
  unfold SchoofWholeNormSplitWork.execute
  dsimp only
  split <;> exact ⟨build_ready ctx _ a _,build_ready ctx _ a _⟩

theorem whole_fields (ctx : Context p height width) (room : ctx.initial.length+1 ≤ width)
    (value : SchoofPairProductWork.Value) (state : Runtime) (domain : Domain ctx value state) (a : Int) :
    (SchoofWholeNormSplitWork.execute ctx room value state domain a).left.context.csharp=ctx.csharp ∧
      (SchoofWholeNormSplitWork.execute ctx room value state domain a).right.context.csharp=ctx.csharp := by
  unfold SchoofWholeNormSplitWork.execute
  dsimp only
  split <;> exact ⟨rfl,rfl⟩

theorem proper_ready (ctx : Context p height width) (value : SchoofPairProductWork.Value) (state : Runtime)
    (domain : SchoofConstructedProperReport.Domain ctx value state) (a : Int) (root : Option (List Int)) :
    Ready (SchoofConstructedProperReport.execute ctx value state domain a root).left ∧
      Ready (SchoofConstructedProperReport.execute ctx value state domain a root).right :=
  ⟨build_ready ctx _ a root,build_ready ctx _ a root⟩

theorem proper_fields (ctx : Context p height width) (value : SchoofPairProductWork.Value) (state : Runtime)
    (domain : SchoofConstructedProperReport.Domain ctx value state) (a : Int) (root : Option (List Int)) :
    (SchoofConstructedProperReport.execute ctx value state domain a root).left.context.csharp=ctx.csharp ∧
      (SchoofConstructedProperReport.execute ctx value state domain a root).right.context.csharp=ctx.csharp := ⟨rfl,rfl⟩

theorem reached_ready (child : Child p height width) (good : SchoofRetryNodeDomain.Good child)
    (value : SchoofPairProductWork.Value) (state : Runtime)
    (failure : SchoofReachedSplitReport.Failure child value state) (a : Int) :
    Ready (SchoofReachedSplitReport.execute child good value state failure a).left ∧
      Ready (SchoofReachedSplitReport.execute child good value state failure a).right := by
  unfold SchoofReachedSplitReport.execute
  split
  · exact whole_ready child.context good.built.2.2 value state _ a
  · exact proper_ready child.context value state _ a child.prepared.root

theorem reached_fields (child : Child p height width) (good : SchoofRetryNodeDomain.Good child)
    (value : SchoofPairProductWork.Value) (state : Runtime)
    (failure : SchoofReachedSplitReport.Failure child value state) (a : Int) :
    (SchoofReachedSplitReport.execute child good value state failure a).left.context.csharp=child.context.csharp ∧
      (SchoofReachedSplitReport.execute child good value state failure a).right.context.csharp=child.context.csharp := by
  unfold SchoofReachedSplitReport.execute
  split
  · exact whole_fields child.context good.built.2.2 value state _ a
  · exact proper_fields child.context value state _ a child.prepared.root

theorem initial_ready (csharp : Bool) (a b : Int) (low : List Int) (positive : 0 < low.length) :
    Ready (SEAElkiesInitialDomain.child csharp p a b low positive) :=
  initialized _ a none

end Cryptopals.SEAElkiesConstructorProvenance
