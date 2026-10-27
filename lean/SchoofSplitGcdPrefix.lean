import SchoofNormQuotientModel
import SchoofPolynomialGcdWork

set_option autoImplicit false

/-! The actual split prefix recomputes the failed coordinate's norm, runs
plain polynomial gcd (including its initial short-dividend division),
and executes the unit/proper/whole guards. All reached arithmetic state
and previous certified query units survive this prefix. -/
namespace Cryptopals.SchoofSplitGcdPrefix

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofSignedProductWork SchoofCubicCacheWork
open SchoofPointRuntime SchoofUnitCacheLookupWork SchoofPolynomialInverseWork

abbrev Value := SchoofPairProductWork.Value
abbrev Call := SchoofPairNormWork.Call

structure Computed where
  norm : Call
  common : List Int
  gcdCost : Nat

inductive Kind where
  | unitRejected
  | proper
  | whole
  deriving DecidableEq

structure Report where
  norm : List Int
  common : List Int
  kind : Kind
  state : Runtime
  cost : Nat

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem parentCanonical (ctx : Context p height width) : normalizeFieldArray p (ctx.initial++[1])=ctx.initial++[1] :=
  SchoofModulusConstructionWork.monic_array_normalized p (Fact.out : Nat.Prime p).one_lt ctx.initial ctx.initialValid

noncomputable def compute (ctx : Context p height width) (value : Value) (state : Runtime) : Computed :=
  let norm := SchoofPairNormWork.step ctx.csharp p ctx.initial ctx.cubic value state.arithmetic
  let canonical := SchoofPairNormWork.step_normalized ctx.csharp p (Fact.out : Nat.Prime p).pos ctx.initial ctx.cubic value state.arithmetic
  ⟨norm,SchoofPolynomialGcdWork.result (!ctx.csharp) p norm.value (ctx.initial++[1]) canonical (parentCanonical ctx),
    SchoofPolynomialGcdWork.cost (!ctx.csharp) p norm.value (ctx.initial++[1]) canonical (parentCanonical ctx)⟩

noncomputable def execute (ctx : Context p height width) (value : Value) (state : Runtime) : Report :=
  let actual := compute ctx value state
  let first := comparisonCost actual.common [1]
  if actual.common=[1] then
    ⟨actual.norm.value,actual.common,.unitRejected,⟨actual.norm.state,state.units⟩,actual.norm.cost+actual.gcdCost+first+8⟩
  else
    ⟨actual.norm.value,actual.common,if actual.common=ctx.initial++[1] then .whole else .proper,
      ⟨actual.norm.state,state.units⟩,actual.norm.cost+actual.gcdCost+first+comparisonCost actual.common (ctx.initial++[1])+12⟩

def gcdBudget (height degree : Nat) : Nat :=
  (degree+1)*(SchoofPolynomialEuclidWork.divisionBudget height (degree+1)+2)+
    EuclidInverseWork.inverseBudget height+SchoofPolynomialArithmeticWork.multiplicationBudget height (degree+1)+8

def budget (ctx : Context p height width) : Nat :=
  SchoofPairNormWork.budget height ctx.initial.length width+gcdBudget height ctx.initial.length+
    2*comparisonBudget height (ctx.initial.length+1)+12

theorem computed_common (ctx : Context p height width) (value : Value) (state : Runtime) :
    (compute ctx value state).common=
      sourceMonicGcd p (compute ctx value state).norm.value (ctx.initial++[1]) :=
  SchoofPolynomialGcdWork.result_exact (!ctx.csharp) p
    (SchoofPairNormWork.step ctx.csharp p ctx.initial ctx.cubic value state.arithmetic).value (ctx.initial++[1])
    (SchoofPairNormWork.step_normalized ctx.csharp p (Fact.out : Nat.Prime p).pos ctx.initial ctx.cubic value state.arithmetic)
    (parentCanonical ctx)

theorem common_canonical (ctx : Context p height width) (value : Value) (state : Runtime) :
    normalizeFieldArray p (compute ctx value state).common=(compute ctx value state).common := by
  rw [computed_common]
  exact sourceMonicGcd_canonical p _ _

theorem common_length (ctx : Context p height width) (value : Value) (state : Runtime) :
    (compute ctx value state).common.length≤ctx.initial.length+1 := by
  rw [computed_common]
  by_cases whole : sourceMonicGcd p (compute ctx value state).norm.value (ctx.initial++[1])=ctx.initial++[1]
  · simp only [whole,List.length_append,List.length_singleton,le_refl]
  · have short := sourceMonicGcd_proper_length p (compute ctx value state).norm.value (ctx.initial++[1])
      (parentCanonical ctx) (SchoofNormQuotientModel.modulus_monic ctx) whole
    simp only [List.length_append,List.length_singleton] at short
    omega

theorem gcd_cost (ctx : Context p height width) (value : Value) (state : Runtime) :
    (compute ctx value state).gcdCost≤gcdBudget height ctx.initial.length := by
  let actual := compute ctx value state
  have work := SchoofPolynomialGcdWork.cost_bound (!ctx.csharp) p actual.norm.value (ctx.initial++[1])
    (SchoofPairNormWork.step_normalized ctx.csharp p (Fact.out : Nat.Prime p).pos ctx.initial ctx.cubic value state.arithmetic)
    (parentCanonical ctx) height ctx.within
  have short := SchoofPairNormWork.step_length ctx.csharp p ctx.initial ctx.cubic value state.arithmetic
  have same : SchoofPolynomialEuclidWork.initialLimit actual.norm.value (ctx.initial++[1])=ctx.initial.length+1 := by
    unfold SchoofPolynomialEuclidWork.initialLimit
    simp only [List.length_append,List.length_singleton]
    change actual.norm.value.length≤ctx.initial.length at short
    omega
  rw [same] at work
  simpa only [actual,compute,List.length_append,List.length_singleton,gcdBudget] using work

theorem fields (ctx : Context p height width) (value : Value) (state : Runtime) :
    (execute ctx value state).norm=(compute ctx value state).norm.value ∧
      (execute ctx value state).common=(compute ctx value state).common ∧
      (execute ctx value state).state=⟨(compute ctx value state).norm.state,state.units⟩ := by
  unfold execute
  dsimp only
  split <;> exact ⟨rfl,rfl,rfl⟩

theorem runtime_valid (ctx : Context p height width) (value : Value) (good : GoodValue p height width value)
    (state : Runtime) (valid : Valid ctx state) : Valid ctx (execute ctx value state).state := by
  rw [(fields ctx value state).2.2]
  have norm := SchoofPairNormWork.step_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt ctx.within
    ctx.initial ctx.cubic ctx.initialValid ctx.degreeBound (by have := ctx.positive; have := ctx.degreeBound; omega)
    ctx.cubicBound value state.arithmetic good.2 valid.1
  exact ⟨norm.2.1,SchoofPairNormWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid value state.arithmetic valid.2.1,valid.2.2⟩

theorem unit_cache_preserved (ctx : Context p height width) (value : Value) (state : Runtime) :
    (execute ctx value state).state.units=state.units := by simp only [(fields ctx value state).2.2]

theorem complete_cost (ctx : Context p height width) (value : Value) (good : GoodValue p height width value)
    (state : Runtime) (valid : Valid ctx state) :
    (execute ctx value state).cost+statePotential ctx (execute ctx value state).state≤budget ctx+statePotential ctx state := by
  let actual := compute ctx value state
  have norm := SchoofPairNormWork.step_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt ctx.within
    ctx.initial ctx.cubic ctx.initialValid ctx.degreeBound (by have := ctx.positive; have := ctx.degreeBound; omega)
    ctx.cubicBound value state.arithmetic good.2 valid.1
  have gcd := gcd_cost ctx value state
  have commonCells := SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (common_canonical ctx value state)
  have modulusCells := SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (parentCanonical ctx)
  have oneCells : Canonical p [1] := by
    intro cell member
    rw [List.mem_singleton] at member
    subst cell
    exact ⟨by omega,by have := (Fact.out : Nat.Prime p).one_lt; exact_mod_cast this⟩
  have first := comparison_cost_bound p height (ctx.initial.length+1) ctx.within actual.common [1]
    commonCells oneCells (common_length ctx value state) (by simp only [List.length_singleton]; omega)
  have second := comparison_cost_bound p height (ctx.initial.length+1) ctx.within actual.common (ctx.initial++[1])
    commonCells modulusCells (common_length ctx value state) (by simp only [List.length_append,List.length_singleton]; omega)
  have normCost := norm.2.2
  change actual.norm.cost+potential height ctx.initial.length width actual.norm.state≤
    SchoofPairNormWork.budget height ctx.initial.length width+potential height ctx.initial.length width state.arithmetic at normCost
  change actual.gcdCost≤gcdBudget height ctx.initial.length at gcd
  unfold execute
  dsimp only
  split <;> dsimp only [statePotential]
  all_goals
    change _≤SchoofPairNormWork.budget height ctx.initial.length width+gcdBudget height ctx.initial.length+
      2*comparisonBudget height (ctx.initial.length+1)+12+potential height ctx.initial.length width state.arithmetic
    change comparisonCost actual.common [1]≤comparisonBudget height (ctx.initial.length+1) at first
    change comparisonCost actual.common (ctx.initial++[1])≤comparisonBudget height (ctx.initial.length+1) at second
    dsimp only [actual] at normCost gcd first second
    omega

theorem common_reference (ctx : Context p height width) (value : Value) (state : Runtime) (valid : Valid ctx state) :
    (execute ctx value state).common=sourceMonicGcd p (SchoofPairNormWork.manual p ctx.initial ctx.cubic value) (ctx.initial++[1]) := by
  rw [(fields ctx value state).2.1,computed_common]
  exact congrArg (fun norm => sourceMonicGcd p norm (ctx.initial++[1]))
    (SchoofPairNormWork.value_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid value state.arithmetic valid.2.1)

theorem failed_not_unit (ctx : Context p height width) (value : Value) (state : Runtime) (valid : Valid ctx state)
    (failed : uncached ctx value=none) : (execute ctx value state).kind≠.unitRejected := by
  have nonunit : (compute ctx value state).common≠[1] := by
    intro unit
    have same := common_reference ctx value state valid
    rw [(fields ctx value state).2.1,unit] at same
    simp only [uncached,same.symm,↓reduceIte] at failed
    split at failed <;> cases failed
  simp [execute,nonunit]
  split <;> simp

theorem whole_norm_empty (ctx : Context p height width) (value : Value) (state : Runtime)
    (whole : (execute ctx value state).kind=.whole) : (execute ctx value state).norm=[] := by
  let actual := compute ctx value state
  have commonWhole : actual.common=ctx.initial++[1] := by
    by_cases unit : actual.common=[1]
    · simp only [execute,show (compute ctx value state).common=actual.common from rfl,ite_eq_left unit] at whole
      cases whole
    · by_cases equal : actual.common=ctx.initial++[1]
      · exact equal
      · simp only [execute,show (compute ctx value state).common=actual.common from rfl,ite_eq_right unit,ite_eq_right equal] at whole
        cases whole
  rw [(fields ctx value state).1]
  apply sourceMonicGcd_whole_forces_norm_empty p actual.norm.value (ctx.initial++[1]) (parentCanonical ctx)
    (SchoofPairNormWork.step_normalized ctx.csharp p (Fact.out : Nat.Prime p).pos ctx.initial ctx.cubic value state.arithmetic)
    (by simp)
    (by
      have length := SchoofPairNormWork.step_length ctx.csharp p ctx.initial ctx.cubic value state.arithmetic
      change actual.norm.value.length≤ctx.initial.length at length
      simp only [List.length_append,List.length_singleton]
      omega)
  exact (computed_common ctx value state).symm.trans commonWhole

end Cryptopals.SchoofSplitGcdPrefix
