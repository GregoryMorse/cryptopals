import SchoofPreparedRootTransport
import SchoofWholeNormSplitWork

set_option autoImplicit false

/-! Degree/sign measures of actual constructed children. These equations
use the eager/lazy stored roots, not an independently supplied reference
component. Proper factors preserve sign kind; the whole-norm sign branch
turns one quadratic component into two linear components of equal degree. -/
namespace Cryptopals.SchoofConstructedChildMeasure

open SchoofPointRuntime SchoofPreparedStartContracts SchoofPreparedRootTransport
open SchoofFactorChildConstruction SchoofSplitTermination SchoofWholeNormSplitWork

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def weight (child : Child p height width) : Nat :=
  SchoofSplitComplexity.weight (component child.context child.prepared.root)

noncomputable def rank (child : Child p height width) : Nat :=
  (component child.context child.prepared.root).rank

theorem positive (child : Child p height width) : 0<weight child :=
  weight_positive child.context child.prepared.root

theorem component_rank (ctx : Context p height width) (root : Option (List Int)) :
    (component ctx root).rank=2*ctx.initial.length+(if root.isNone then 1 else 0) := by
  simp only [RuntimeComponent.rank,RuntimeComponent.shape,SchoofSplitTermination.rank,component,modulus_degree,Option.isNone_map]

theorem build_weight (ctx : Context p height width) (raw : Input p height width) (a : Int) (root : Option (List Int)) :
    weight (build ctx raw a root)=(childContext ctx raw).initial.length*(if root.isNone then 2 else 1) := by
  change SchoofSplitComplexity.weight (component (childContext ctx raw) (initializeValues (childContext ctx raw) a root).root)=_
  rw [prepared_weight,component_weight]

theorem build_rank (ctx : Context p height width) (raw : Input p height width) (a : Int) (root : Option (List Int)) :
    rank (build ctx raw a root)=2*(childContext ctx raw).initial.length+(if root.isNone then 1 else 0) := by
  change (component (childContext ctx raw) (initializeValues (childContext ctx raw) a root).root).rank=_
  rw [component_rank,stored_kind]

theorem factor_conserved (ctx : Context p height width) (input : List Int)
    (nonunit : SchoofComputedFactor.factor ctx input≠[1])
    (proper : SchoofComputedFactor.factor ctx input≠ctx.initial++[1]) (a : Int) (root : Option (List Int)) :
    weight (build ctx (left ctx input nonunit proper) a root)+weight (build ctx (right ctx input nonunit proper) a root)=
      SchoofSplitComplexity.weight (component ctx root) := by
  rw [build_weight,build_weight,component_weight,← Nat.add_mul]
  rw [(child_degrees ctx input nonunit proper).2.2.2.2]

theorem factor_rank_decreases (ctx : Context p height width) (input : List Int)
    (nonunit : SchoofComputedFactor.factor ctx input≠[1])
    (proper : SchoofComputedFactor.factor ctx input≠ctx.initial++[1]) (a : Int) (root : Option (List Int)) :
    rank (build ctx (left ctx input nonunit proper) a root)<(component ctx root).rank ∧
      rank (build ctx (right ctx input nonunit proper) a root)<(component ctx root).rank := by
  have degrees := child_degrees ctx input nonunit proper
  rw [build_rank,build_rank,component_rank]
  omega

theorem sign_conserved (ctx : Context p height width) (room : ctx.initial.length+1≤width) (a : Int) (leftRoot rightRoot : List Int) :
    weight (build ctx (SchoofSignChildConstruction.modulusInput ctx room) a (some leftRoot))+
      weight (build ctx (SchoofSignChildConstruction.modulusInput ctx room) a (some rightRoot))=
      SchoofSplitComplexity.weight (component ctx none) := by
  rw [build_weight,build_weight,component_weight,SchoofSignChildConstruction.same_initial]
  simp only [Option.isNone_some,Option.isNone_none,Bool.false_eq_true,↓reduceIte,Nat.mul_one]
  omega

theorem sign_rank_decreases (ctx : Context p height width) (room : ctx.initial.length+1≤width) (a : Int) (root : List Int) :
    rank (build ctx (SchoofSignChildConstruction.modulusInput ctx room) a (some root))<(component ctx none).rank := by
  rw [build_rank,component_rank,SchoofSignChildConstruction.same_initial]
  simp only [Option.isNone_some,Option.isNone_none,Bool.false_eq_true,↓reduceIte]
  omega

theorem whole_conserved (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : SchoofPairProductWork.Value) (state : Runtime) (domain : Domain ctx value state) (a : Int) :
    weight (execute ctx room value state domain a).left+weight (execute ctx room value state domain a).right=
      SchoofSplitComplexity.weight (component ctx none) := by
  unfold execute
  dsimp only
  split
  · exact sign_conserved ctx room a _ _
  · exact factor_conserved ctx value.2 _ _ a none

theorem whole_rank_decreases (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : SchoofPairProductWork.Value) (state : Runtime) (domain : Domain ctx value state) (a : Int) :
    rank (execute ctx room value state domain a).left<(component ctx none).rank ∧
      rank (execute ctx room value state domain a).right<(component ctx none).rank := by
  unfold execute
  dsimp only
  split
  · exact ⟨sign_rank_decreases ctx room a _,sign_rank_decreases ctx room a _⟩
  · exact factor_rank_decreases ctx value.2 _ _ a none

end Cryptopals.SchoofConstructedChildMeasure
