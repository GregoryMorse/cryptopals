import SchoofReachedWork
import SchoofUnitCacheInvariantWork
import SchoofPreparationPrimitivesWork

set_option autoImplicit false

/-! A joint projective-attempt runtime retains the actual arithmetic
cache, lazy cubic and certified unit snapshots. Cache-independent query
erasure and work rules include rejection and its already reached state. -/
namespace Cryptopals.SchoofPointRuntime

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofCubicCacheWork SchoofUnitCacheLookupWork
open SchoofReachedWork

structure Context (p height width : Nat) where
  csharp : Bool
  initial : List Int
  cubic : List Int
  initialValid : Canonical p initial
  positive : 0 < initial.length
  degreeBound : initial.length ≤ width
  within : p < 2^height
  cubicBound : Bounded height width cubic

structure Runtime where
  arithmetic : State
  units : List Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

def Valid (ctx : Context p height width) (state : Runtime) : Prop :=
  BoundedState p height width state.arithmetic ∧
  Correct p ctx.initial ctx.cubic state.arithmetic ∧
  SchoofUnitCacheInvariantWork.Invariant p height width ctx.initial ctx.cubic state.units

def entries (state : Runtime) : Nat := state.units.length

def statePotential (ctx : Context p height width) (state : Runtime) : Nat :=
  potential height ctx.initial.length width state.arithmetic

def queryBudget (ctx : Context p height width) (count : Nat) : Nat :=
  SchoofUnitCacheQueryWork.budget height ctx.initial.length width count

omit [Fact (Nat.Prime p)] in
theorem query_budget_mono (ctx : Context p height width) : Monotone (queryBudget ctx) := by
  intro small large order
  have term := Nat.mul_le_mul_right (equalityBudget height width+1) order
  unfold queryBudget SchoofUnitCacheQueryWork.budget searchBudget
  omega

abbrev Checked {A : Type} (ctx : Context p height width) (queries arithmetic : Nat)
    (run : Run Runtime Value A) (reference : Except Value A) (post : A → Prop) : Prop :=
  Spec (Valid ctx) entries (statePotential ctx) (queryBudget ctx)
    queries arithmetic run reference post

def optionResult {A : Type} (value : Value) : Option A → Except Value A
  | none => .error value
  | some answer => .ok answer

noncomputable def uncached (ctx : Context p height width) (value : Value) : Option Bool :=
  if value=([],[]) then some true else
    if sourceMonicGcd p (SchoofPairNormWork.manual p ctx.initial ctx.cubic value) (ctx.initial++[1])=[1]
    then some false else none

theorem reference_uncached (ctx : Context p height width) (value : Value) (units : List Value)
    (certified : ∀ entry ∈ units,
      sourceMonicGcd p (SchoofPairNormWork.manual p ctx.initial ctx.cubic entry) (ctx.initial++[1])=[1]) :
    (SchoofUnitCacheQueryWork.reference p ctx.initial ctx.cubic value units).1=uncached ctx value := by
  classical
  by_cases zero : value=([],[])
  · simp only [SchoofUnitCacheQueryWork.reference,uncached,ite_eq_left zero]
  · by_cases hit : value ∈ units
    · simp only [SchoofUnitCacheQueryWork.reference,uncached,ite_eq_right zero,
        ite_eq_left hit,ite_eq_left (certified value hit)]
    · simp only [SchoofUnitCacheQueryWork.reference,uncached,ite_eq_right zero,ite_eq_right hit]
      split <;> rfl

noncomputable def query (ctx : Context p height width) (value : Value) : Run Runtime Value Bool :=
  fun state =>
    let actual := SchoofUnitCacheQueryWork.run ctx.csharp p ctx.initial ctx.cubic
      ctx.initialValid ctx.positive value state.arithmetic state.units
    ⟨optionResult value actual.result,⟨actual.state,actual.entries⟩,actual.cost⟩

theorem query_checked (ctx : Context p height width) (value : Value)
    (good : GoodValue p height width value) :
    Checked ctx 1 0 (query ctx value) (optionResult value (uncached ctx value)) (fun _ => True) := by
  intro state hs
  have work := SchoofUnitCacheQueryWork.closed ctx.csharp p height width ctx.within
    ctx.initial ctx.cubic ctx.initialValid ctx.positive ctx.degreeBound ctx.cubicBound
    value good state.arithmetic hs.1 state.units hs.2.2.good
  have frame := SchoofUnitCacheInvariantWork.run_frame ctx.csharp p height width ctx.initial ctx.cubic
    ctx.initialValid ctx.positive value good state.arithmetic hs.2.1 state.units hs.2.2
  have correct := SchoofUnitCacheQueryWork.state_correct ctx.csharp p ctx.initial ctx.cubic
    ctx.initialValid ctx.positive value state.arithmetic state.units hs.2.1
  have erased := congrArg Prod.fst (SchoofUnitCacheQueryWork.erasure ctx.csharp p ctx.initial ctx.cubic
    ctx.initialValid ctx.positive value state.arithmetic state.units hs.2.1)
  have uncachedEq := reference_uncached ctx value state.units hs.2.2.unit
  change (SchoofUnitCacheQueryWork.run ctx.csharp p ctx.initial ctx.cubic ctx.initialValid
    ctx.positive value state.arithmetic state.units).result=_ at erased
  have resultEq := congrArg (optionResult (A := Bool) value) (erased.trans uncachedEq)
  refine ⟨resultEq,⟨work.1,correct,frame.1⟩,frame.2,by simp,?_⟩
  have monotonic := query_budget_mono ctx (show state.units.length ≤ state.units.length+1 by omega)
  change queryBudget ctx state.units.length ≤ queryBudget ctx (state.units.length+1) at monotonic
  change (SchoofUnitCacheQueryWork.run ctx.csharp p ctx.initial ctx.cubic ctx.initialValid ctx.positive
    value state.arithmetic state.units).cost+
      potential height ctx.initial.length width (SchoofUnitCacheQueryWork.run ctx.csharp p ctx.initial ctx.cubic
        ctx.initialValid ctx.positive value state.arithmetic state.units).state ≤
    0+1*queryBudget ctx (entries state+1)+statePotential ctx state
  dsimp only [entries,statePotential]
  have workBound := work.2
  change _ ≤ queryBudget ctx state.units.length+potential height ctx.initial.length width state.arithmetic at workBound
  simpa only [zero_add,one_mul] using workBound.trans (Nat.add_le_add_right monotonic _)

def liftArithmetic (step : State → SchoofPairLinearWork.Result) : Run Runtime Value Value :=
  fun state =>
    let actual := step state.arithmetic
    ⟨.ok actual.value,⟨actual.state,state.units⟩,actual.cost⟩

theorem lift_checked (ctx : Context p height width)
    (step : State → SchoofPairLinearWork.Result) (reference : Value) (budget : Nat)
    (law : ∀ state, BoundedState p height width state → Correct p ctx.initial ctx.cubic state →
      GoodValue p height width (step state).value ∧
      BoundedState p height width (step state).state ∧
      Correct p ctx.initial ctx.cubic (step state).state ∧
      (step state).value=reference ∧
      (step state).cost+potential height ctx.initial.length width (step state).state ≤
        budget+potential height ctx.initial.length width state) :
    Checked ctx 0 budget (liftArithmetic step) (.ok reference) (GoodValue p height width) := by
  intro state hs
  obtain ⟨good,bounded,correct,erased,work⟩ := law state.arithmetic hs.1 hs.2.1
  refine ⟨congrArg Except.ok erased,⟨bounded,correct,hs.2.2⟩,by simp [liftArithmetic,entries],?_,?_⟩
  · intro value found
    have same := Except.ok.inj found
    change (step state.arithmetic).value=value at same
    rw [← same]
    exact good
  · simpa only [liftArithmetic,statePotential,zero_add,zero_mul,Nat.add_zero] using work

theorem checked_bind {A B : Type} (ctx : Context p height width)
    (queries arithmetic laterQueries laterArithmetic : Nat)
    (first : Run Runtime Value A) (next : A → Run Runtime Value B)
    (reference : Except Value A) (laterReference : A → Except Value B)
    (middle : A → Prop) (post : B → Prop)
    (head : Checked ctx queries arithmetic first reference middle)
    (tail : ∀ value, middle value →
      Checked ctx laterQueries laterArithmetic (next value) (laterReference value) post) :
    Checked ctx (queries+laterQueries) (arithmetic+laterArithmetic+1)
      (bind first next) (reference.bind laterReference) post :=
  bind_spec (Valid ctx) entries (statePotential ctx) (queryBudget ctx) (query_budget_mono ctx)
    queries arithmetic laterQueries laterArithmetic first next reference laterReference middle post head tail

theorem checked_weaken {A : Type} (ctx : Context p height width)
    (queries arithmetic moreQueries moreArithmetic : Nat) (run : Run Runtime Value A)
    (reference : Except Value A) (post : A → Prop)
    (spec : Checked ctx queries arithmetic run reference post)
    (queryOrder : queries ≤ moreQueries) (workOrder : arithmetic ≤ moreArithmetic) :
    Checked ctx moreQueries moreArithmetic run reference post :=
  weaken (Valid ctx) entries (statePotential ctx) (queryBudget ctx) (query_budget_mono ctx)
    queries arithmetic moreQueries moreArithmetic run reference post spec queryOrder workOrder

end Cryptopals.SchoofPointRuntime
