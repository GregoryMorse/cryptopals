import SchoofProperSplitWork
import SchoofConstructedChildGeometry

set_option autoImplicit false

/-! Package the actual norm-factor branch in the same stored-child
vocabulary used by the whole-norm branch. Branch guards are derived from
the reached prefix, and both constructor reports are retained before any
child visit begins. No proposed factors or constructor costs are inputs. -/
namespace Cryptopals.SchoofConstructedProperReport

open Polynomial SchoofPointRuntime SchoofPreparedStartContracts SchoofFixedCanonicalArrays
open SchoofReducedTraceOperands SchoofSignedProductWork SchoofFactorChildConstruction
open SchoofPreparedRootTransport SchoofWholeNormSplitWork

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

structure Domain (ctx : Context p height width) (value : Value) (state : Runtime) : Prop where
  reduced : ReducedValue p ctx.initial.length value
  valid : Valid ctx state
  proper : (SchoofSplitGcdPrefix.execute ctx value state).kind=.proper

structure Report (p height width : Nat) where
  left : Child p height width
  right : Child p height width
  state : Runtime
  cost : Nat

theorem details (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) :
    SchoofComputedFactor.factor ctx (SchoofProperSplitWork.norm ctx value)≠[1] ∧
      SchoofComputedFactor.factor ctx (SchoofProperSplitWork.norm ctx value)≠ctx.initial++[1] :=
  SchoofProperSplitWork.proper_details ctx value state domain.valid domain.proper

noncomputable def execute (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) (a : Int) (root : Option (List Int)) : Report p height width :=
  let input := SchoofProperSplitWork.norm ctx value
  let nonunit := (details ctx value state domain).1
  let proper := (details ctx value state domain).2
  ⟨build ctx (left ctx input nonunit proper) a root,build ctx (right ctx input nonunit proper) a root,
    (SchoofSplitGcdPrefix.execute ctx value state).state,
    SchoofProperSplitWork.cost ctx value state nonunit proper a root⟩

noncomputable def budget (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) : Nat :=
  SchoofProperSplitWork.budget ctx value (details ctx value state domain).1 (details ctx value state domain).2

theorem parent_valid (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) (a : Int) (root : Option (List Int)) :
    Valid ctx (execute ctx value state domain a root).state :=
  (SchoofProperSplitWork.parent_runtime_preserved ctx value (reduced_good ctx value domain.reduced) state domain.valid).1

theorem parent_units (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) (a : Int) (root : Option (List Int)) :
    (execute ctx value state domain a root).state.units=state.units :=
  (SchoofProperSplitWork.parent_runtime_preserved ctx value (reduced_good ctx value domain.reduced) state domain.valid).2

theorem children_generated (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) (wide : 2≤width) (a : Int) (aBound : a.natAbs.size≤height)
    (root : Option (List Int)) (rootBound : ∀ stored, root=some stored → Bounded height width stored) :
    Generated (execute ctx value state domain a root).left.context (execute ctx value state domain a root).left.prepared ∧
      Generated (execute ctx value state domain a root).right.context (execute ctx value state domain a root).right.prepared :=
  SchoofProperSplitWork.children_generated ctx value _ _ wide a aBound root rootBound

theorem children_accept (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) (a : Int) (root : Option (List Int))
    (laws : ∀ stored, root=some stored → SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic stored) :
    (execute ctx value state domain a root).left.prepared.accepted=true ∧
      (execute ctx value state domain a root).right.prepared.accepted=true :=
  SchoofProperSplitWork.children_accept ctx value _ _ a root laws

theorem children_room (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) (a : Int) (root : Option (List Int)) :
    (execute ctx value state domain a root).left.context.initial.length+1≤width ∧
      (execute ctx value state domain a root).right.context.initial.length+1≤width :=
  ⟨SchoofSignChildConstruction.child_room ctx _,SchoofSignChildConstruction.child_room ctx _⟩

theorem complete_cost (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) (wide : 2≤width) (a : Int) (aBound : a.natAbs.size≤height)
    (root : Option (List Int)) (rootBound : ∀ stored, root=some stored → Bounded height width stored) :
    (execute ctx value state domain a root).cost+statePotential ctx (execute ctx value state domain a root).state+
      childPotential (execute ctx value state domain a root).left+childPotential (execute ctx value state domain a root).right≤
      budget ctx value state domain+statePotential ctx state :=
  SchoofProperSplitWork.complete_cost ctx value (reduced_good ctx value domain.reduced) state domain.valid _ _ wide a aBound root rootBound

theorem weights_conserved (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) (a : Int) (root : Option (List Int)) :
    SchoofConstructedChildMeasure.weight (execute ctx value state domain a root).left+
      SchoofConstructedChildMeasure.weight (execute ctx value state domain a root).right=
      SchoofSplitComplexity.weight (component ctx root) :=
  SchoofConstructedChildMeasure.factor_conserved ctx (SchoofProperSplitWork.norm ctx value) _ _ a root

theorem ranks_decrease (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) (a : Int) (root : Option (List Int)) :
    SchoofConstructedChildMeasure.rank (execute ctx value state domain a root).left<(component ctx root).rank ∧
      SchoofConstructedChildMeasure.rank (execute ctx value state domain a root).right<(component ctx root).rank :=
  SchoofConstructedChildMeasure.factor_rank_decreases ctx (SchoofProperSplitWork.norm ctx value) _ _ a root

theorem children_valid (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) (original : Polynomial (ZMod p)) (a : Int) (root : Option (List Int))
    (parent : SchoofComponentInvariant.Valid original (denote p ctx.cubic) (component ctx root)) :
    SchoofComponentInvariant.Valid original (denote p ctx.cubic)
      (component (execute ctx value state domain a root).left.context (execute ctx value state domain a root).left.prepared.root) ∧
    SchoofComponentInvariant.Valid original (denote p ctx.cubic)
      (component (execute ctx value state domain a root).right.context (execute ctx value state domain a root).right.prepared.root) :=
  SchoofConstructedChildGeometry.factor_children_valid ctx (SchoofProperSplitWork.norm ctx value) _ _ original a root parent

theorem children_squarefree (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) (a : Int) (root : Option (List Int))
    (squarefree : Squarefree (denote p (ctx.initial++[1]))) :
    Squarefree (denote p ((execute ctx value state domain a root).left.context.initial++[1])) ∧
      Squarefree (denote p ((execute ctx value state domain a root).right.context.initial++[1])) :=
  ⟨SchoofConstructedChildGeometry.child_squarefree ctx _ (both_divide ctx _ _ _).1 squarefree,
    SchoofConstructedChildGeometry.child_squarefree ctx _ (both_divide ctx _ _ _).2 squarefree⟩

theorem children_cubic_unit (ctx : Context p height width) (value : Value) (state : Runtime)
    (domain : Domain ctx value state) (a : Int) (root : Option (List Int))
    (unit : IsCoprime (denote p (ctx.initial++[1])) (denote p ctx.cubic)) :
    IsCoprime (denote p ((execute ctx value state domain a root).left.context.initial++[1])) (denote p (execute ctx value state domain a root).left.context.cubic) ∧
      IsCoprime (denote p ((execute ctx value state domain a root).right.context.initial++[1])) (denote p (execute ctx value state domain a root).right.context.cubic) :=
  ⟨SchoofConstructedChildGeometry.child_cubic_unit ctx _ (both_divide ctx _ _ _).1 unit,
    SchoofConstructedChildGeometry.child_cubic_unit ctx _ (both_divide ctx _ _ _).2 unit⟩

end Cryptopals.SchoofConstructedProperReport
