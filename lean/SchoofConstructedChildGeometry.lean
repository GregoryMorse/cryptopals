import SchoofConstructedChildMeasure

set_option autoImplicit false

/-! The full mathematical domain passes to actual child contexts and
stored roots. Squarefreeness and cubic coprimality descend through the
computed normalized divisor; eager root reduction preserves the entire
polynomial congruence, not merely evaluations at prime-field points. -/
namespace Cryptopals.SchoofConstructedChildGeometry

open Polynomial SchoofFixedCanonicalArrays SchoofPointRuntime SchoofPreparedStartContracts
open SchoofPreparedRootTransport SchoofFactorChildConstruction SchoofWholeNormSplitWork

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem root_laws_of_valid (ctx : Context p height width) (original : Polynomial (ZMod p))
    (root : Option (List Int)) (valid : SchoofComponentInvariant.Valid original (denote p ctx.cubic) (component ctx root))
    (raw : List Int) (found : root=some raw) : SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic raw := by
  have divides := valid.sign (denote p raw) (by simp only [component,found,Option.map_some])
  have zero := (modByMonic_eq_zero_iff_dvd valid.monic).mpr divides
  rw [sub_modByMonic] at zero
  exact sub_eq_zero.mp zero

theorem child_squarefree (ctx : Context p height width) (raw : Input p height width)
    (divides : denote p raw.values∣denote p (ctx.initial++[1]))
    (squarefree : Squarefree (denote p (ctx.initial++[1]))) :
    Squarefree (denote p ((childContext ctx raw).initial++[1])) :=
  Squarefree.squarefree_of_dvd (child_divides_parent ctx raw divides) squarefree

theorem child_cubic_unit (ctx : Context p height width) (raw : Input p height width)
    (divides : denote p raw.values∣denote p (ctx.initial++[1]))
    (unit : IsCoprime (denote p (ctx.initial++[1])) (denote p ctx.cubic)) :
    IsCoprime (denote p ((childContext ctx raw).initial++[1])) (denote p (childContext ctx raw).cubic) := by
  obtain ⟨other,equation⟩ := child_divides_parent ctx raw divides
  obtain ⟨u,v,bezout⟩ := unit
  refine ⟨u*other,v,?_⟩
  change u*other*denote p ((childContext ctx raw).initial++[1])+v*denote p ctx.cubic=1
  change u*(denote p (ctx.initial++[1]))+v*denote p ctx.cubic=1 at bezout
  rw [equation] at bezout
  convert bezout using 1
  ring

theorem build_valid (ctx : Context p height width) (raw : Input p height width)
    (divides : denote p raw.values∣denote p (ctx.initial++[1]))
    (original : Polynomial (ZMod p)) (a : Int) (root : Option (List Int))
    (parent : SchoofComponentInvariant.Valid original (denote p ctx.cubic) (component ctx root)) :
    SchoofComponentInvariant.Valid original (denote p ctx.cubic)
      (component (build ctx raw a root).context (build ctx raw a root).prepared.root) := by
  apply prepared_valid (childContext ctx raw) original ((child_divides_parent ctx raw divides).trans parent.divides) a root
  intro stored found
  exact root_law_inherited ctx raw divides stored (root_laws_of_valid ctx original root parent stored found)

theorem factor_children_valid (ctx : Context p height width) (input : List Int)
    (nonunit : SchoofComputedFactor.factor ctx input≠[1])
    (proper : SchoofComputedFactor.factor ctx input≠ctx.initial++[1])
    (original : Polynomial (ZMod p)) (a : Int) (root : Option (List Int))
    (parent : SchoofComponentInvariant.Valid original (denote p ctx.cubic) (component ctx root)) :
    SchoofComponentInvariant.Valid original (denote p ctx.cubic)
      (component (build ctx (left ctx input nonunit proper) a root).context (build ctx (left ctx input nonunit proper) a root).prepared.root) ∧
    SchoofComponentInvariant.Valid original (denote p ctx.cubic)
      (component (build ctx (right ctx input nonunit proper) a root).context (build ctx (right ctx input nonunit proper) a root).prepared.root) :=
  ⟨build_valid ctx _ (both_divide ctx input nonunit proper).1 original a root parent,
    build_valid ctx _ (both_divide ctx input nonunit proper).2 original a root parent⟩

theorem sign_child_valid (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (original : Polynomial (ZMod p)) (a : Int)
    (parent : SchoofComponentInvariant.Valid original (denote p ctx.cubic) (component ctx none))
    (root : List Int) (law : SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic root) :
    SchoofComponentInvariant.Valid original (denote p ctx.cubic)
      (component (build ctx (SchoofSignChildConstruction.modulusInput ctx room) a (some root)).context
        (build ctx (SchoofSignChildConstruction.modulusInput ctx room) a (some root)).prepared.root) := by
  have childParent := component_valid ctx original parent.divides (some root) (by intro stored same; cases same; exact law)
  exact build_valid ctx (SchoofSignChildConstruction.modulusInput ctx room) (dvd_refl _) original a (some root) childParent

theorem whole_children_valid (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : SchoofPairProductWork.Value) (state : Runtime) (domain : Domain ctx value state)
    (original : Polynomial (ZMod p)) (a : Int)
    (parent : SchoofComponentInvariant.Valid original (denote p ctx.cubic) (component ctx none)) :
    SchoofComponentInvariant.Valid original (denote p ctx.cubic)
      (component (execute ctx room value state domain a).left.context (execute ctx room value state domain a).left.prepared.root) ∧
    SchoofComponentInvariant.Valid original (denote p ctx.cubic)
      (component (execute ctx room value state domain a).right.context (execute ctx room value state domain a).right.prepared.root) := by
  let next := after ctx value state domain
  have validNext := after_valid ctx value state domain
  unfold execute
  dsimp only
  split
  · rename_i unit
    have laws := SchoofSignChildConstruction.root_laws ctx value domain.reduced unit next.state validNext (empty_norm ctx value state domain)
    exact ⟨sign_child_valid ctx room original a parent _ laws.1,sign_child_valid ctx room original a parent _ laws.2⟩
  · exact factor_children_valid ctx value.2 _ _ original a none parent

end Cryptopals.SchoofConstructedChildGeometry
