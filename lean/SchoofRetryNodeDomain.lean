import SchoofConstructedProperReport

set_option autoImplicit false

/-! The actual retry node's mathematical domain. Both computed split
branches preserve it: constructor/runtime acceptance, global input room,
squarefreeness, nonzero two, cubic coprimality and the stored root law.
These are inherited mathematical invariants, not successful-run premises. -/
namespace Cryptopals.SchoofRetryNodeDomain

open Polynomial SchoofFixedCanonicalArrays SchoofPointRuntime SchoofPreparedStartContracts
open SchoofWholeNormSplitWork SchoofPreparedRootTransport SchoofFactorChildConstruction

variable {p height width : Nat} [Fact (Nat.Prime p)]

structure Good (child : Child p height width) : Prop where
  built : ChildGood child
  squarefree : Squarefree (denote p (child.context.initial++[1]))
  two : (2 : ZMod p)≠0
  cubicUnit : IsCoprime (denote p (child.context.initial++[1])) (denote p child.context.cubic)
  rootLaw : ∀ raw, child.prepared.root=some raw → SchoofConstructedFrobeniusWork.RootLaw p child.context.initial child.context.cubic raw

theorem of_geometry (child : Child p height width) (built : ChildGood child) (original : Polynomial (ZMod p))
    (valid : SchoofComponentInvariant.Valid original (denote p child.context.cubic) (component child.context child.prepared.root))
    (squarefree : Squarefree (denote p (child.context.initial++[1]))) (two : (2 : ZMod p)≠0)
    (unit : IsCoprime (denote p (child.context.initial++[1])) (denote p child.context.cubic)) : Good child :=
  ⟨built,squarefree,two,unit,SchoofConstructedChildGeometry.root_laws_of_valid child.context original child.prepared.root valid⟩

theorem self_geometry (child : Child p height width) (good : Good child) :
    SchoofComponentInvariant.Valid (denote p (child.context.initial++[1])) (denote p child.context.cubic)
      (component child.context child.prepared.root) :=
  component_valid child.context _ (dvd_refl _) child.prepared.root good.rootLaw

theorem whole_squarefree (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : SchoofPairProductWork.Value) (state : Runtime) (domain : Domain ctx value state) (a : Int) :
    Squarefree (denote p ((execute ctx room value state domain a).left.context.initial++[1])) ∧
      Squarefree (denote p ((execute ctx room value state domain a).right.context.initial++[1])) := by
  unfold execute
  dsimp only
  split
  · change Squarefree (denote p ((childContext ctx (SchoofSignChildConstruction.modulusInput ctx room)).initial++[1])) ∧
      Squarefree (denote p ((childContext ctx (SchoofSignChildConstruction.modulusInput ctx room)).initial++[1]))
    rw [SchoofSignChildConstruction.same_initial]
    exact ⟨domain.squarefree,domain.squarefree⟩
  · exact ⟨SchoofConstructedChildGeometry.child_squarefree ctx _ (both_divide ctx _ _ _).1 domain.squarefree,
      SchoofConstructedChildGeometry.child_squarefree ctx _ (both_divide ctx _ _ _).2 domain.squarefree⟩

theorem whole_cubic_unit (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : SchoofPairProductWork.Value) (state : Runtime) (domain : Domain ctx value state) (a : Int) :
    IsCoprime (denote p ((execute ctx room value state domain a).left.context.initial++[1])) (denote p (execute ctx room value state domain a).left.context.cubic) ∧
      IsCoprime (denote p ((execute ctx room value state domain a).right.context.initial++[1])) (denote p (execute ctx room value state domain a).right.context.cubic) := by
  unfold execute
  dsimp only
  split
  · change IsCoprime (denote p ((childContext ctx (SchoofSignChildConstruction.modulusInput ctx room)).initial++[1])) (denote p ctx.cubic) ∧
      IsCoprime (denote p ((childContext ctx (SchoofSignChildConstruction.modulusInput ctx room)).initial++[1])) (denote p ctx.cubic)
    rw [SchoofSignChildConstruction.same_initial]
    exact ⟨domain.cubicUnit,domain.cubicUnit⟩
  · exact ⟨SchoofConstructedChildGeometry.child_cubic_unit ctx _ (both_divide ctx _ _ _).1 domain.cubicUnit,
      SchoofConstructedChildGeometry.child_cubic_unit ctx _ (both_divide ctx _ _ _).2 domain.cubicUnit⟩

theorem proper_cubic (ctx : Context p height width) (value : SchoofPairProductWork.Value) (state : Runtime)
    (domain : SchoofConstructedProperReport.Domain ctx value state) (a : Int) (root : Option (List Int)) :
    (SchoofConstructedProperReport.execute ctx value state domain a root).left.context.cubic=ctx.cubic ∧
      (SchoofConstructedProperReport.execute ctx value state domain a root).right.context.cubic=ctx.cubic := ⟨rfl,rfl⟩

theorem whole_cubic (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : SchoofPairProductWork.Value) (state : Runtime) (domain : Domain ctx value state) (a : Int) :
    (execute ctx room value state domain a).left.context.cubic=ctx.cubic ∧
      (execute ctx room value state domain a).right.context.cubic=ctx.cubic := by
  unfold execute
  dsimp only
  split <;> exact ⟨rfl,rfl⟩

theorem proper_children_good (child : Child p height width) (good : Good child)
    (value : SchoofPairProductWork.Value) (state : Runtime) (domain : SchoofConstructedProperReport.Domain child.context value state)
    (wide : 2≤width) (a : Int) (aBound : a.natAbs.size≤height) :
    Good (SchoofConstructedProperReport.execute child.context value state domain a child.prepared.root).left ∧
      Good (SchoofConstructedProperReport.execute child.context value state domain a child.prepared.root).right := by
  have generated := SchoofConstructedProperReport.children_generated child.context value state domain wide a aBound child.prepared.root good.built.1.rootBound
  have accepted := SchoofConstructedProperReport.children_accept child.context value state domain a child.prepared.root good.rootLaw
  have room := SchoofConstructedProperReport.children_room child.context value state domain a child.prepared.root
  have squarefree := SchoofConstructedProperReport.children_squarefree child.context value state domain a child.prepared.root good.squarefree
  have unit := SchoofConstructedProperReport.children_cubic_unit child.context value state domain a child.prepared.root good.cubicUnit
  have geometric := SchoofConstructedProperReport.children_valid child.context value state domain _ a child.prepared.root (self_geometry child good)
  exact ⟨of_geometry _ ⟨generated.1,accepted.1,room.1⟩ _ geometric.1 squarefree.1 good.two unit.1,
    of_geometry _ ⟨generated.2,accepted.2,room.2⟩ _ geometric.2 squarefree.2 good.two unit.2⟩

theorem whole_children_good (ctx : Context p height width) (room : ctx.initial.length+1≤width)
    (value : SchoofPairProductWork.Value) (state : Runtime) (domain : Domain ctx value state)
    (wide : 2≤width) (a : Int) (aBound : a.natAbs.size≤height) :
    Good (execute ctx room value state domain a).left ∧ Good (execute ctx room value state domain a).right := by
  have generated := children_good ctx room value state domain wide a aBound
  have squarefree := whole_squarefree ctx room value state domain a
  have unit := whole_cubic_unit ctx room value state domain a
  have parent := component_valid ctx (denote p (ctx.initial++[1])) (dvd_refl _) none (by intro raw impossible; cases impossible)
  have geometric := SchoofConstructedChildGeometry.whole_children_valid ctx room value state domain _ a parent
  have cubic := whole_cubic ctx room value state domain a
  refine ⟨of_geometry _ generated.1 (denote p (ctx.initial++[1])) ?_ squarefree.1 domain.two unit.1,
    of_geometry _ generated.2 (denote p (ctx.initial++[1])) ?_ squarefree.2 domain.two unit.2⟩
  · rw [cubic.1]
    exact geometric.1
  · rw [cubic.2]
    exact geometric.2

end Cryptopals.SchoofRetryNodeDomain
