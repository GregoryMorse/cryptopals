import SchoofSelectedRootArrays

set_option autoImplicit false

/-! Source-order selected-root work: the separately executed checked
inverse, negative constant, cached product, opposite and equality guard.
Python computes the inverse before negation; C# reverses these two pure
calls. Both costs are retained, and neither changes the arithmetic cache.
The parent's unit snapshots and cubic slot survive this arithmetic. -/
namespace Cryptopals.SchoofSelectedRootWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays SchoofSignedProductWork
open SchoofPointRuntime SchoofReducedTraceOperands SchoofCubicCacheWork SchoofPolynomialInverseWork

abbrev Value := SchoofPairProductWork.Value

structure Report where
  root : List Int
  opposite : List Int
  state : Runtime
  cost : Nat

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def selectedCall (ctx : Context p height width) (value : Value)
    (reduced : ReducedValue p ctx.initial.length value) (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1])
    (state : Runtime) : SchoofBinaryPowerWork.Step (List Int) State :=
  multiply ctx.csharp p ctx.initial (SchoofCanonicalNegationWork.host ctx.csharp p value.1)
    (SchoofComputedSignInverse.inverse ctx value reduced unit) state.arithmetic

noncomputable def execute (ctx : Context p height width) (value : Value)
    (reduced : ReducedValue p ctx.initial.length value) (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1])
    (state : Runtime) : Report :=
  let actual := selectedCall ctx value reduced unit state
  let opposite := SchoofCanonicalNegationWork.host ctx.csharp p actual.value
  ⟨actual.value,opposite,⟨actual.state,state.units⟩,
    SchoofComputedSignInverse.cost ctx value reduced+SchoofCanonicalNegationWork.cost ctx.csharp p value.1+
      actual.cost+SchoofCanonicalNegationWork.cost ctx.csharp p actual.value+comparisonCost actual.value opposite+12⟩

theorem root_canonical (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) :
    normalizeFieldArray p (execute ctx value reduced unit state).root=(execute ctx value reduced unit state).root :=
  SchoofModularProductWork.value_canonical ctx.csharp p (Fact.out : Nat.Prime p).pos ctx.initial _ _ state.arithmetic.cache

theorem root_length (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) :
    (execute ctx value reduced unit state).root.length≤ctx.initial.length :=
  SchoofModularProductWork.value_length ctx.csharp p ctx.initial _ _ state.arithmetic.cache

theorem opposite_canonical (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) :
    normalizeFieldArray p (execute ctx value reduced unit state).opposite=(execute ctx value reduced unit state).opposite :=
  SchoofCanonicalNegationWork.host_normalized ctx.csharp p (Fact.out : Nat.Prime p).pos _ (root_canonical ctx value reduced unit state)

theorem opposite_length (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) :
    (execute ctx value reduced unit state).opposite.length≤ctx.initial.length := by
  change (SchoofCanonicalNegationWork.host ctx.csharp p (execute ctx value reduced unit state).root).length≤ctx.initial.length
  rw [SchoofCanonicalNegationWork.host_length ctx.csharp p (Fact.out : Nat.Prime p).pos _ (root_canonical ctx value reduced unit state)]
  exact root_length ctx value reduced unit state

theorem root_exact (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state) :
    (execute ctx value reduced unit state).root=SchoofSelectedRootArrays.root ctx value reduced unit := by
  have actual := multiply_manual ctx.csharp p ctx.initial ctx.cubic
    (SchoofCanonicalNegationWork.host ctx.csharp p value.1) (SchoofComputedSignInverse.inverse ctx value reduced unit)
    ctx.initialValid state.arithmetic valid.2.1
  rw [SchoofCanonicalNegationWork.host_eq_source ctx.csharp p (Fact.out : Nat.Prime p).pos value.1 reduced.1.1] at actual
  change (multiply ctx.csharp p ctx.initial (SchoofCanonicalNegationWork.host ctx.csharp p value.1)
    (SchoofComputedSignInverse.inverse ctx value reduced unit) state.arithmetic).value=_
  rw [SchoofCanonicalNegationWork.host_eq_source ctx.csharp p (Fact.out : Nat.Prime p).pos value.1 reduced.1.1]
  exact actual

theorem opposite_exact (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state) :
    (execute ctx value reduced unit state).opposite=SchoofSelectedRootArrays.opposite ctx value reduced unit := by
  change SchoofCanonicalNegationWork.host ctx.csharp p (execute ctx value reduced unit state).root=_
  rw [SchoofCanonicalNegationWork.host_eq_source ctx.csharp p (Fact.out : Nat.Prime p).pos _ (root_canonical ctx value reduced unit state),root_exact ctx value reduced unit state valid]
  rfl

theorem root_bounded (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) :
    Bounded height width (execute ctx value reduced unit state).root :=
  canonical_bounded p height width ctx.within _
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (root_canonical ctx value reduced unit state))
    ((root_length ctx value reduced unit state).trans ctx.degreeBound)

theorem state_valid (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state) :
    Valid ctx (execute ctx value reduced unit state).state := by
  have negative := SchoofCanonicalNegationWork.host_bounded ctx.csharp p height width (Fact.out : Nat.Prime p).pos ctx.within value.1
    reduced.1.1 (reduced.1.2.trans ctx.degreeBound)
  have actual := multiply_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt ctx.within
    ctx.initial ctx.initialValid ctx.degreeBound (by have := ctx.positive; have := ctx.degreeBound; omega)
    (SchoofCanonicalNegationWork.host ctx.csharp p value.1) (SchoofComputedSignInverse.inverse ctx value reduced unit)
    state.arithmetic negative (SchoofComputedSignInverse.inverse_bounded ctx value reduced unit) valid.1
  exact ⟨actual.2.1,multiply_correct ctx.csharp p ctx.initial ctx.cubic _ _ state.arithmetic valid.2.1,valid.2.2⟩

theorem units_preserved (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) :
    (execute ctx value reduced unit state).state.units=state.units := rfl

theorem potential_preserved (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) :
    statePotential ctx (execute ctx value reduced unit state).state=statePotential ctx state := rfl

def budget (ctx : Context p height width) : Nat :=
  SchoofNormInverseWork.budget height ctx.initial.length+2*SchoofCanonicalNegationWork.budget height width+
    SchoofModularProductWork.budget height ctx.initial.length width+comparisonBudget height width+12

theorem complete_cost (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state) :
    (execute ctx value reduced unit state).cost≤budget ctx := by
  have inverse := SchoofComputedSignInverse.complete_cost ctx value reduced
  have negative := SchoofCanonicalNegationWork.host_bounded ctx.csharp p height width (Fact.out : Nat.Prime p).pos ctx.within value.1
    reduced.1.1 (reduced.1.2.trans ctx.degreeBound)
  have product := multiply_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt ctx.within ctx.initial ctx.initialValid
    ctx.degreeBound (by have := ctx.positive; have := ctx.degreeBound; omega) (SchoofCanonicalNegationWork.host ctx.csharp p value.1)
    (SchoofComputedSignInverse.inverse ctx value reduced unit) state.arithmetic negative (SchoofComputedSignInverse.inverse_bounded ctx value reduced unit) valid.1
  have first := SchoofCanonicalNegationWork.cost_bound ctx.csharp p height width ctx.within value.1
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ reduced.1.1) (reduced.1.2.trans ctx.degreeBound)
  have second := SchoofCanonicalNegationWork.cost_bound ctx.csharp p height width ctx.within (execute ctx value reduced unit state).root
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (root_canonical ctx value reduced unit state))
    ((root_length ctx value reduced unit state).trans ctx.degreeBound)
  have comparison := comparison_cost_bound p height width ctx.within (execute ctx value reduced unit state).root
    (execute ctx value reduced unit state).opposite
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (root_canonical ctx value reduced unit state))
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (opposite_canonical ctx value reduced unit state))
    ((root_length ctx value reduced unit state).trans ctx.degreeBound) ((opposite_length ctx value reduced unit state).trans ctx.degreeBound)
  have productWork := product.2.2
  change (selectedCall ctx value reduced unit state).cost≤SchoofModularProductWork.budget height ctx.initial.length width at productWork
  change SchoofComputedSignInverse.cost ctx value reduced+SchoofCanonicalNegationWork.cost ctx.csharp p value.1+
    (selectedCall ctx value reduced unit state).cost+SchoofCanonicalNegationWork.cost ctx.csharp p (execute ctx value reduced unit state).root+
    comparisonCost (execute ctx value reduced unit state).root (execute ctx value reduced unit state).opposite+12≤_
  unfold budget
  omega

end Cryptopals.SchoofSelectedRootWork
