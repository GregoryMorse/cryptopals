import SchoofPointTraceWork
import SchoofConstructedFrobeniusWork

set_option autoImplicit false

/-! The point getters preceding Frobenius. CSharp reduces X and an
optional raw Y root; Python reads its generated prepared attributes.
All reached reducer state and work are retained in their source order. -/
namespace Cryptopals.SchoofPreparedPointReads

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPreparationPrimitivesWork
open SchoofPointRuntime SchoofPointSchedules SchoofPointScheduleBounds
open SchoofUnitCacheLookupWork SchoofPointBranchRules

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

def readY (ctx : Context p height width) (root : Option (List Int)) (state : State) :
    SchoofBinaryPowerWork.Step Value State :=
  match root with
  | none => ⟨([],[1]),state,4⟩
  | some raw =>
      let actual := SchoofProjectionWork.rootRead ctx.csharp p ctx.initial raw state
      ⟨(actual.value,[]),actual.state,actual.cost+4⟩

theorem read_y_closed (ctx : Context p height width) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw)
    (ready : ∀ raw, root=some raw → ctx.csharp=false → normalizeFieldArray p raw=raw)
    (state : State) (bounded : BoundedState p height width state)
    (correct : Correct p ctx.initial ctx.cubic state) :
    GoodValue p height width (readY ctx root state).value ∧
      BoundedState p height width (readY ctx root state).state ∧
      Correct p ctx.initial ctx.cubic (readY ctx root state).state ∧
      (readY ctx root state).cost≤reductionBudget height ctx.initial.length width+4 := by
  have zero := zero_good p height width
  have one := one_good ctx
  cases root with
  | none => exact ⟨⟨⟨zero.1.1,one.1.1⟩,zero.2.1,one.2.1⟩,bounded,correct,by dsimp only [readY]; omega⟩
  | some raw =>
      have actual := SchoofProjectionWork.root_read_closed ctx.csharp p height width
        (Fact.out : Nat.Prime p).one_lt ctx.within ctx.initial raw ctx.initialValid ctx.degreeBound
        (by have := ctx.positive; have := ctx.degreeBound; omega) (rootBound raw rfl) state bounded
      have normalized : normalizeFieldArray p (SchoofProjectionWork.rootRead ctx.csharp p ctx.initial raw state).value=
          (SchoofProjectionWork.rootRead ctx.csharp p ctx.initial raw state).value := by
        cases host : ctx.csharp with
        | false => simpa only [SchoofProjectionWork.rootRead,host,Bool.false_eq_true,↓reduceIte] using ready raw rfl host
        | true => simpa only [SchoofProjectionWork.rootRead,host,↓reduceIte] using
            reduce_canonical true p (Fact.out : Nat.Prime p).pos ctx.initial raw state
      exact ⟨⟨⟨normalized,zero.1.1⟩,actual.1,zero.2.1⟩,actual.2.1,
        SchoofProjectionWork.root_read_correct ctx.csharp p ctx.initial ctx.cubic raw state correct,
        by change (SchoofProjectionWork.rootRead ctx.csharp p ctx.initial raw state).cost+4≤_; omega⟩

omit [Fact (Nat.Prime p)] in
theorem read_y_potential (ctx : Context p height width) (root : Option (List Int)) (state : State) :
    potential height ctx.initial.length width (readY ctx root state).state=
      potential height ctx.initial.length width state := by
  cases root with
  | none => rfl
  | some raw =>
      change potential height ctx.initial.length width (SchoofProjectionWork.rootRead ctx.csharp p ctx.initial raw state).state=_
      unfold SchoofProjectionWork.rootRead
      split <;> rfl

def readPoint (ctx : Context p height width) (storedX : List Int) (root : Option (List Int)) (state : State) :
    SchoofBinaryPowerWork.Step Point State :=
  let x := SchoofFrobeniusWork.xRead ctx.csharp p ctx.initial storedX state
  let y := readY ctx root x.state
  ⟨⟨(x.value,[]),y.value,SchoofPairPowerWork.one⟩,y.state,x.cost+y.cost+16⟩

def budget (ctx : Context p height width) : Nat := 2*reductionBudget height ctx.initial.length width+20

theorem read_point_closed (ctx : Context p height width) (wide : 2≤width)
    (storedX : List Int) (storedBound : Bounded height width storedX)
    (storedReady : ctx.csharp=false → normalizeFieldArray p storedX=storedX)
    (root : Option (List Int)) (rootBound : ∀ raw, root=some raw → Bounded height width raw)
    (ready : ∀ raw, root=some raw → ctx.csharp=false → normalizeFieldArray p raw=raw)
    (state : State) (bounded : BoundedState p height width state)
    (correct : Correct p ctx.initial ctx.cubic state) :
    GoodPoint p height width (readPoint ctx storedX root state).value ∧
      BoundedState p height width (readPoint ctx storedX root state).state ∧
      Correct p ctx.initial ctx.cubic (readPoint ctx storedX root state).state ∧
      (readPoint ctx storedX root state).cost≤budget ctx := by
  let x := SchoofFrobeniusWork.xRead ctx.csharp p ctx.initial storedX state
  have hx := SchoofFrobeniusWork.x_read_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt
    ctx.within ctx.initial storedX ctx.initialValid ctx.degreeBound wide storedBound state bounded
  have xc := SchoofFrobeniusWork.x_read_correct ctx.csharp p ctx.initial ctx.cubic storedX state correct
  have xn : normalizeFieldArray p x.value=x.value := by
    cases host : ctx.csharp with
    | false => simpa only [x,SchoofFrobeniusWork.xRead,host,Bool.false_eq_true,↓reduceIte] using storedReady host
    | true => simpa only [x,SchoofFrobeniusWork.xRead,host,↓reduceIte] using
        reduce_canonical true p (Fact.out : Nat.Prime p).pos ctx.initial [0,1] state
  have hy := read_y_closed ctx root rootBound ready x.state hx.2.1 xc
  have zero := zero_good p height width
  refine ⟨⟨⟨⟨xn,zero.1.1⟩,hx.1,zero.2.1⟩,hy.1,one_good ctx⟩,hy.2.1,hy.2.2.1,?_⟩
  change x.cost+(readY ctx root x.state).cost+16≤budget ctx
  have first : x.cost≤reductionBudget height ctx.initial.length width := hx.2.2
  have second := hy.2.2.2
  unfold budget
  omega

omit [Fact (Nat.Prime p)] in
theorem read_point_potential (ctx : Context p height width) (storedX : List Int)
    (root : Option (List Int)) (state : State) :
    potential height ctx.initial.length width (readPoint ctx storedX root state).state=
      potential height ctx.initial.length width state := by
  rw [show (readPoint ctx storedX root state).state=
      (readY ctx root (SchoofFrobeniusWork.xRead ctx.csharp p ctx.initial storedX state).state).state from rfl,
    read_y_potential]
  unfold SchoofFrobeniusWork.xRead
  split <;> rfl

def pointReference (ctx : Context p height width) (root : Option (List Int)) : Point :=
  ⟨(SchoofCubicCacheWork.manual p ctx.initial [0,1],[]),
    match root with
    | none => ([],[1])
    | some raw => (SchoofCubicCacheWork.manual p ctx.initial raw,[]),SchoofPairPowerWork.one⟩

theorem read_point_reference (ctx : Context p height width) (storedX : List Int)
    (storedCorrect : ctx.csharp=false → storedX=SchoofCubicCacheWork.manual p ctx.initial [0,1])
    (root : Option (List Int))
    (ready : ∀ raw, root=some raw → ctx.csharp=false → normalizeFieldArray p raw=raw ∧ raw.length≤ctx.initial.length)
    (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    (readPoint ctx storedX root state).value=pointReference ctx root := by
  have hx := SchoofFrobeniusWork.x_read_manual ctx.csharp p ctx.initial ctx.cubic storedX ctx.initialValid storedCorrect state correct
  have hc := SchoofFrobeniusWork.x_read_correct ctx.csharp p ctx.initial ctx.cubic storedX state correct
  cases root with
  | none => exact congrArg (fun values => (⟨(values,[]),([],[1]),SchoofPairPowerWork.one⟩ : Point)) hx
  | some raw =>
      have hy := SchoofProjectionWork.root_read_manual ctx.csharp p ctx.initial ctx.cubic raw ctx.initialValid
        (ready raw rfl) (SchoofFrobeniusWork.xRead ctx.csharp p ctx.initial storedX state).state hc
      change (⟨((SchoofFrobeniusWork.xRead ctx.csharp p ctx.initial storedX state).value,[]),
        ((SchoofProjectionWork.rootRead ctx.csharp p ctx.initial raw (SchoofFrobeniusWork.xRead ctx.csharp p ctx.initial storedX state).state).value,[]),
        SchoofPairPowerWork.one⟩ : Point)=_
      rw [hx,hy]
      rfl

end Cryptopals.SchoofPreparedPointReads
