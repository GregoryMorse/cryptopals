import SchoofSelectedRootWork

set_option autoImplicit false

/-! C# checks the selected root's square before constructing children;
Python performs its two eager checks in the child constructors instead.
Repeated-root and square rejection retain the exact reached work/state. -/
namespace Cryptopals.SchoofSignRootValidation

open Polynomial SchoofIntBridge SchoofFixedCanonicalArrays SchoofSignedProductWork
open SchoofPointRuntime SchoofReducedTraceOperands SchoofCubicCacheWork SchoofPolynomialInverseWork

abbrev Value := SchoofPairProductWork.Value

structure SquareReport where
  accepted : Bool
  state : Runtime
  cost : Nat

inductive Status where
  | repeatedRejected
  | curveRejected
  | accepted
  deriving DecidableEq

structure Report where
  status : Status
  root : List Int
  opposite : List Int
  state : Runtime
  cost : Nat

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def checkSquare (ctx : Context p height width) (root : List Int) (state : Runtime) : SquareReport :=
  if ctx.csharp then
    let square := multiply ctx.csharp p ctx.initial root root state.arithmetic
    let cubic := load ctx.csharp p ctx.initial ctx.cubic square.state
    ⟨decide (square.value=cubic.value),⟨cubic.state,state.units⟩,square.cost+cubic.cost+comparisonCost square.value cubic.value+8⟩
  else ⟨true,state,2⟩

def squareBudget (ctx : Context p height width) : Nat :=
  SchoofModularProductWork.budget height ctx.initial.length width+comparisonBudget height width+10

theorem square_valid (ctx : Context p height width) (root : List Int) (bounded : Bounded height width root)
    (state : Runtime) (valid : Valid ctx state) : Valid ctx (checkSquare ctx root state).state := by
  have product := multiply_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt ctx.within ctx.initial ctx.initialValid
    ctx.degreeBound (by have := ctx.positive; have := ctx.degreeBound; omega) root root state.arithmetic bounded bounded valid.1
  have correct := multiply_correct ctx.csharp p ctx.initial ctx.cubic root root state.arithmetic valid.2.1
  have loaded := load_bounded ctx.csharp p height width (Fact.out : Nat.Prime p).pos ctx.within ctx.initial ctx.cubic
    ctx.degreeBound ctx.cubicBound (multiply ctx.csharp p ctx.initial root root state.arithmetic).state product.2.1
  unfold checkSquare
  split
  · exact ⟨loaded.2,load_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid _ correct,valid.2.2⟩
  · exact valid

omit [Fact (Nat.Prime p)] in
theorem square_units (ctx : Context p height width) (root : List Int) (state : Runtime) :
    (checkSquare ctx root state).state.units=state.units := by unfold checkSquare; split <;> rfl

theorem square_cost (ctx : Context p height width) (root : List Int) (bounded : Bounded height width root)
    (state : Runtime) (valid : Valid ctx state) :
    (checkSquare ctx root state).cost+statePotential ctx (checkSquare ctx root state).state≤squareBudget ctx+statePotential ctx state := by
  let square := multiply ctx.csharp p ctx.initial root root state.arithmetic
  let cubic := load ctx.csharp p ctx.initial ctx.cubic square.state
  have product := multiply_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt ctx.within ctx.initial ctx.initialValid
    ctx.degreeBound (by have := ctx.positive; have := ctx.degreeBound; omega) root root state.arithmetic bounded bounded valid.1
  have correct := multiply_correct ctx.csharp p ctx.initial ctx.cubic root root state.arithmetic valid.2.1
  have loadWork := load_potential ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt ctx.within ctx.initial ctx.cubic
    ctx.initialValid ctx.degreeBound (by have := ctx.positive; have := ctx.degreeBound; omega) ctx.cubicBound square.state product.2.1
  have squareCanonical := SchoofModularProductWork.value_canonical ctx.csharp p (Fact.out : Nat.Prime p).pos ctx.initial root root state.arithmetic.cache
  have cubicCanonical := load_canonical ctx.csharp p ctx.initial ctx.cubic square.state correct
  have comparison := comparison_cost_bound p height width ctx.within square.value cubic.value
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ squareCanonical)
    (SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ cubicCanonical)
    ((SchoofModularProductWork.value_length ctx.csharp p ctx.initial root root state.arithmetic.cache).trans ctx.degreeBound)
    ((load_bounded ctx.csharp p height width (Fact.out : Nat.Prime p).pos ctx.within ctx.initial ctx.cubic
      ctx.degreeBound ctx.cubicBound square.state product.2.1).1.1)
  have productWork := product.2.2
  change square.cost≤SchoofModularProductWork.budget height ctx.initial.length width at productWork
  have samePotential : potential height ctx.initial.length width square.state=statePotential ctx state := rfl
  change cubic.cost+potential height ctx.initial.length width cubic.state≤2+potential height ctx.initial.length width square.state at loadWork
  rw [samePotential] at loadWork
  unfold checkSquare
  split
  · change square.cost+cubic.cost+comparisonCost square.value cubic.value+8+
      potential height ctx.initial.length width cubic.state≤_
    unfold squareBudget
    omega
  · change 2+statePotential ctx state≤_
    unfold squareBudget
    omega

theorem square_acceptance (ctx : Context p height width) (root : List Int) (state : Runtime) (valid : Valid ctx state)
    (law : SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic root) : (checkSquare ctx root state).accepted=true := by
  let square := multiply ctx.csharp p ctx.initial root root state.arithmetic
  let cubic := load ctx.csharp p ctx.initial ctx.cubic square.state
  have correct := multiply_correct ctx.csharp p ctx.initial ctx.cubic root root state.arithmetic valid.2.1
  have squareMeaning := SchoofModularProductWork.value_polynomial ctx.csharp p ctx.initial root root state.arithmetic.cache ctx.initialValid valid.2.1.1
  have cubicMeaning := load_polynomial ctx.csharp p ctx.initial ctx.cubic ctx.initialValid square.state correct
  have meaning : denote p square.value=denote p cubic.value := by
    rw [show denote p square.value=(denote p root*denote p root)%ₘdenote p (ctx.initial++[1]) from squareMeaning,cubicMeaning]
    simpa only [SchoofConstructedFrobeniusWork.RootLaw,pow_two] using law
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p _ _ meaning
  rw [show normalizeFieldArray p square.value=square.value from
    SchoofModularProductWork.value_canonical ctx.csharp p (Fact.out : Nat.Prime p).pos ctx.initial root root state.arithmetic.cache,
    load_canonical ctx.csharp p ctx.initial ctx.cubic square.state correct] at arrays
  unfold checkSquare
  split
  · exact decide_eq_true arrays
  · rfl

noncomputable def execute (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) : Report :=
  let roots := SchoofSelectedRootWork.execute ctx value reduced unit state
  if roots.root=roots.opposite then ⟨.repeatedRejected,roots.root,roots.opposite,roots.state,roots.cost+6⟩
  else
    let check := checkSquare ctx roots.root roots.state
    ⟨if check.accepted then .accepted else .curveRejected,roots.root,roots.opposite,check.state,roots.cost+check.cost+6⟩

def budget (ctx : Context p height width) : Nat := SchoofSelectedRootWork.budget ctx+squareBudget ctx+6

theorem fields (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) :
    (execute ctx value reduced unit state).root=(SchoofSelectedRootWork.execute ctx value reduced unit state).root ∧
      (execute ctx value reduced unit state).opposite=(SchoofSelectedRootWork.execute ctx value reduced unit state).opposite := by
  unfold execute; dsimp only; split <;> exact ⟨rfl,rfl⟩

theorem state_valid (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state) :
    Valid ctx (execute ctx value reduced unit state).state := by
  have roots := SchoofSelectedRootWork.state_valid ctx value reduced unit state valid
  unfold execute
  dsimp only
  split
  · exact roots
  · exact square_valid ctx _ (SchoofSelectedRootWork.root_bounded ctx value reduced unit state) _ roots

theorem units_preserved (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) :
    (execute ctx value reduced unit state).state.units=state.units := by
  unfold execute
  dsimp only
  split
  · rfl
  · rw [square_units]
    rfl

theorem complete_cost (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state) :
    (execute ctx value reduced unit state).cost+statePotential ctx (execute ctx value reduced unit state).state≤budget ctx+statePotential ctx state := by
  let roots := SchoofSelectedRootWork.execute ctx value reduced unit state
  have rootsWork := SchoofSelectedRootWork.complete_cost ctx value reduced unit state valid
  change roots.cost≤SchoofSelectedRootWork.budget ctx at rootsWork
  have check := square_cost ctx roots.root (SchoofSelectedRootWork.root_bounded ctx value reduced unit state)
    roots.state (SchoofSelectedRootWork.state_valid ctx value reduced unit state valid)
  have potential := SchoofSelectedRootWork.potential_preserved ctx value reduced unit state
  change statePotential ctx roots.state=statePotential ctx state at potential
  rw [potential] at check
  unfold execute
  dsimp only
  split
  · change roots.cost+6+statePotential ctx roots.state≤_
    rw [potential]
    unfold budget
    omega
  · change roots.cost+(checkSquare ctx roots.root roots.state).cost+6+statePotential ctx (checkSquare ctx roots.root roots.state).state≤_
    unfold budget
    omega

theorem accepted_of_geometry (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value)
    (unit : sourceMonicGcd p value.2 (ctx.initial++[1])=[1]) (state : Runtime) (valid : Valid ctx state)
    (empty : SchoofPairNormWork.manual p ctx.initial ctx.cubic value=[]) (two : (2 : ZMod p)≠0)
    (coprime : IsCoprime (denote p (ctx.initial++[1])) (denote p ctx.cubic)) :
    (execute ctx value reduced unit state).status=.accepted := by
  have different : (SchoofSelectedRootWork.execute ctx value reduced unit state).root≠(SchoofSelectedRootWork.execute ctx value reduced unit state).opposite := by
    rw [SchoofSelectedRootWork.root_exact ctx value reduced unit state valid,SchoofSelectedRootWork.opposite_exact ctx value reduced unit state valid]
    exact SchoofSelectedRootArrays.roots_distinct ctx value reduced unit empty two coprime
  have law : SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic (SchoofSelectedRootWork.execute ctx value reduced unit state).root := by
    rw [SchoofSelectedRootWork.root_exact ctx value reduced unit state valid]
    exact SchoofSelectedRootArrays.root_curve ctx value reduced unit empty
  have check := square_acceptance ctx _ _ (SchoofSelectedRootWork.state_valid ctx value reduced unit state valid) law
  simp only [execute,ite_eq_right different,check,↓reduceIte]

end Cryptopals.SchoofSignRootValidation
