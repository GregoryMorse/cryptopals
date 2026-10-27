import SchoofProperSplitWork

set_option autoImplicit false

/-! The second, plain gcd in a whole-norm split. It acts on the actually
reached y coefficient, retains the parent arithmetic/unit state, and does
not repeat norm computation, initialization, or the global prechecks. -/
namespace Cryptopals.SchoofCoefficientGcdWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofPointRuntime SchoofReducedTraceOperands SchoofPolynomialInverseWork

abbrev Value := SchoofPairProductWork.Value

inductive Kind where
  | signs
  | proper
  | nilpotentRejected
  deriving DecidableEq

structure Report where
  common : List Int
  kind : Kind
  state : Runtime
  cost : Nat

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def common (ctx : Context p height width) (value : Value)
    (reduced : ReducedValue p ctx.initial.length value) : List Int :=
  SchoofPolynomialGcdWork.result (!ctx.csharp) p value.2 (ctx.initial++[1]) reduced.2.1 (SchoofSplitGcdPrefix.parentCanonical ctx)

noncomputable def gcdCost (ctx : Context p height width) (value : Value)
    (reduced : ReducedValue p ctx.initial.length value) : Nat :=
  SchoofPolynomialGcdWork.cost (!ctx.csharp) p value.2 (ctx.initial++[1]) reduced.2.1 (SchoofSplitGcdPrefix.parentCanonical ctx)

theorem common_exact (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value) :
    common ctx value reduced=sourceMonicGcd p value.2 (ctx.initial++[1]) :=
  SchoofPolynomialGcdWork.result_exact (!ctx.csharp) p _ _ _ _

theorem common_canonical (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value) :
    normalizeFieldArray p (common ctx value reduced)=common ctx value reduced := by
  rw [common_exact]
  exact sourceMonicGcd_canonical p _ _

theorem common_length (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value) :
    (common ctx value reduced).length≤ctx.initial.length+1 := by
  rw [common_exact]
  by_cases whole : sourceMonicGcd p value.2 (ctx.initial++[1])=ctx.initial++[1]
  · simp only [whole,List.length_append,List.length_singleton,le_refl]
  · have short := sourceMonicGcd_proper_length p value.2 (ctx.initial++[1])
      (SchoofSplitGcdPrefix.parentCanonical ctx) (SchoofNormQuotientModel.modulus_monic ctx) whole
    simp only [List.length_append,List.length_singleton] at short
    omega

theorem gcd_cost (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value) :
    gcdCost ctx value reduced≤SchoofSplitGcdPrefix.gcdBudget height ctx.initial.length := by
  have work := SchoofPolynomialGcdWork.cost_bound (!ctx.csharp) p value.2 (ctx.initial++[1])
    reduced.2.1 (SchoofSplitGcdPrefix.parentCanonical ctx) height ctx.within
  have limit : SchoofPolynomialEuclidWork.initialLimit value.2 (ctx.initial++[1])=ctx.initial.length+1 := by
    have := reduced.2.2
    unfold SchoofPolynomialEuclidWork.initialLimit
    simp only [List.length_append,List.length_singleton]
    omega
  rw [limit] at work
  simpa only [gcdCost,List.length_append,List.length_singleton,SchoofSplitGcdPrefix.gcdBudget] using work

noncomputable def execute (ctx : Context p height width) (value : Value)
    (reduced : ReducedValue p ctx.initial.length value) (state : Runtime) : Report :=
  let divisor := common ctx value reduced
  if divisor=[1] then ⟨divisor,.signs,state,gcdCost ctx value reduced+comparisonCost divisor [1]+12⟩
  else ⟨divisor,if divisor=ctx.initial++[1] then .nilpotentRejected else .proper,state,
    gcdCost ctx value reduced+comparisonCost divisor [1]+comparisonCost divisor (ctx.initial++[1])+16⟩

def budget (ctx : Context p height width) : Nat :=
  SchoofSplitGcdPrefix.gcdBudget height ctx.initial.length+2*comparisonBudget height (ctx.initial.length+1)+16

theorem state_preserved (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value) (state : Runtime) :
    (execute ctx value reduced state).state=state := by unfold execute; dsimp only; split <;> rfl

theorem complete_cost (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value) (state : Runtime) :
    (execute ctx value reduced state).cost≤budget ctx := by
  have work := gcd_cost ctx value reduced
  have cells := SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (common_canonical ctx value reduced)
  have parent := SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (SchoofSplitGcdPrefix.parentCanonical ctx)
  have one : SchoofCanonicalCoefficients.Canonical p [1] := by
    intro cell member
    rw [List.mem_singleton] at member
    subst cell
    exact ⟨by omega,by exact_mod_cast (Fact.out : Nat.Prime p).one_lt⟩
  have first := comparison_cost_bound p height (ctx.initial.length+1) ctx.within _ [1] cells one
    (common_length ctx value reduced) (by simp only [List.length_singleton]; omega)
  have second := comparison_cost_bound p height (ctx.initial.length+1) ctx.within _ (ctx.initial++[1]) cells parent
    (common_length ctx value reduced) (by simp only [List.length_append,List.length_singleton]; exact le_rfl)
  unfold execute
  dsimp only
  split <;> dsimp only
  all_goals unfold budget; omega

theorem signs_iff (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value) (state : Runtime) :
    (execute ctx value reduced state).kind=.signs ↔ sourceMonicGcd p value.2 (ctx.initial++[1])=[1] := by
  unfold execute
  dsimp only
  rw [common_exact]
  split
  · simp_all only [iff_self]
  · split <;> simp_all

theorem proper_iff (ctx : Context p height width) (value : Value) (reduced : ReducedValue p ctx.initial.length value) (state : Runtime) :
    (execute ctx value reduced state).kind=.proper ↔
      sourceMonicGcd p value.2 (ctx.initial++[1])≠[1] ∧ sourceMonicGcd p value.2 (ctx.initial++[1])≠ctx.initial++[1] := by
  unfold execute
  dsimp only
  rw [common_exact]
  split
  · simp_all
  · split <;> simp_all

end Cryptopals.SchoofCoefficientGcdWork
