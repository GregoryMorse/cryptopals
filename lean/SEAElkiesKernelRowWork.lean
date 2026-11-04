import SchoofPointArithmetic

set_option autoImplicit false

/-! One literal homogeneous-kernel row: power product, value product,
raw signed scalar reduction/full pair scale, then pair addition. The
source does not skip zero coefficients. Counter work is separately paid. -/
namespace Cryptopals.SEAElkiesKernelRowWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofUnitCacheLookupWork
open SchoofPointRuntime

abbrev Value := SchoofPairProductWork.Value
abbrev Acc := Value × Value

def GoodAcc (p height width : Nat) (value : Acc) : Prop :=
  GoodValue p height width value.1 ∧ GoodValue p height width value.2

structure Trace where
  power : SchoofPairLinearWork.Result
  product : SchoofPairLinearWork.Result
  scaled : SchoofPairLinearWork.Result
  added : SchoofPairLinearWork.Result

def trace {p height width : Nat} (ctx : Context p height width)
    (X Z2 : Value) (acc : Acc) (coefficient : Int) (state : State) : Trace :=
  let power := SchoofPairProductWork.step ctx.csharp p ctx.initial ctx.cubic acc.1 Z2 state
  let product := SchoofPairProductWork.step ctx.csharp p ctx.initial ctx.cubic acc.2 X power.state
  let scaled := SchoofPairScaleWork.step ctx.csharp p ctx.initial ctx.cubic power.value coefficient product.state
  let added := SchoofPairLinearWork.addStep ctx.csharp p ctx.initial product.value scaled.value scaled.state
  ⟨power,product,scaled,added⟩

def counterCost (index : Nat) : Nat :=
  SchoofSchoolbookWork.charge index 0+SchoofSchoolbookWork.charge index 1+8

def counterBudget (counterBits : Nat) : Nat := (counterBits+1)^2+(counterBits+2)^2+8

theorem counter_cost_bound (index counterBits : Nat) (within : index.size ≤ counterBits) :
    counterCost index ≤ counterBudget counterBits := by
  have comparison := SchoofSubtractionRowWork.charge_of_sizes (index:Int) 0 counterBits 0 within (by decide)
  have advance := SchoofSubtractionRowWork.charge_of_sizes (index:Int) 1 counterBits 1 within (by decide)
  unfold counterCost counterBudget
  norm_num only [Nat.add_zero,Nat.add_assoc] at comparison advance
  omega

def execute {p height width : Nat} (ctx : Context p height width)
    (X Z2 : Value) (acc : Acc) (coefficient : Int) (index : Nat) (state : State) :
    SchoofBinaryPowerWork.Step Acc State :=
  let t := trace ctx X Z2 acc coefficient state
  ⟨(t.power.value,t.added.value),t.added.state,
    t.power.cost+t.product.cost+t.scaled.cost+t.added.cost+counterCost index+8⟩

def budget {p height width : Nat} (ctx : Context p height width) (inputBits counterBits : Nat) : Nat :=
  2*SchoofPairProductWork.unitBudget height ctx.initial.length width+
    SchoofPairScaleWork.budget height inputBits ctx.initial.length width+
      SchoofPairLinearWork.addBudget height ctx.initial.length width+counterBudget counterBits+8

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem execute_closed (ctx : Context p height width) (inputBits counterBits : Nat)
    (X Z2 : Value) (xGood : GoodValue p height width X) (zGood : GoodValue p height width Z2)
    (acc : Acc) (accGood : GoodAcc p height width acc) (coefficient : Int)
    (coefficientBound : coefficient.natAbs.size ≤ inputBits) (index : Nat) (indexBound : index.size ≤ counterBits)
    (state : State) (valid : BoundedState p height width state) :
    GoodAcc p height width (execute ctx X Z2 acc coefficient index state).value ∧
      BoundedState p height width (execute ctx X Z2 acc coefficient index state).state ∧
      (execute ctx X Z2 acc coefficient index state).cost+
        potential height ctx.initial.length width (execute ctx X Z2 acc coefficient index state).state ≤
        budget ctx inputBits counterBits+potential height ctx.initial.length width state := by
  let t := trace ctx X Z2 acc coefficient state
  have positive : 0 < width := by have := ctx.positive; have := ctx.degreeBound; omega
  have hp := SchoofPairProductWork.step_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt
    ctx.within ctx.initial ctx.cubic ctx.initialValid ctx.degreeBound positive ctx.cubicBound acc.1 Z2 state accGood.1.2 zGood.2 valid
  have hv := SchoofPairProductWork.step_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt
    ctx.within ctx.initial ctx.cubic ctx.initialValid ctx.degreeBound positive ctx.cubicBound acc.2 X t.power.state accGood.2.2 xGood.2 hp.2.1
  have hs := SchoofPairScaleWork.step_closed ctx.csharp p height inputBits width (Fact.out : Nat.Prime p).one_lt
    ctx.within ctx.initial ctx.cubic ctx.initialValid ctx.degreeBound positive ctx.cubicBound t.power.value coefficient hp.1 coefficientBound t.product.state hv.2.1
  have ha := SchoofPairLinearWork.add_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt
    ctx.within ctx.initial ctx.initialValid ctx.degreeBound positive t.product.value t.scaled.value t.scaled.state hv.1 hs.1 hs.2.1
  refine ⟨⟨⟨SchoofPairScaleWork.product_normalized ctx.csharp p (Fact.out : Nat.Prime p).pos
    ctx.initial ctx.cubic acc.1 Z2 state,hp.1⟩,
    ⟨SchoofPairLinearWork.add_normalized ctx.csharp p (Fact.out : Nat.Prime p).pos
      ctx.initial t.product.value t.scaled.value t.scaled.state,ha.1⟩⟩,ha.2.1,?_⟩
  have cp := hp.2.2
  have cv := hv.2.2
  have cs := hs.2.2.2
  have ca := ha.2.2
  have ci := counter_cost_bound index counterBits indexBound
  have same : potential height ctx.initial.length width t.added.state=
      potential height ctx.initial.length width t.scaled.state :=
    SchoofPairLinearWork.add_potential ctx.csharp p height ctx.initial.length width
      ctx.initial t.product.value t.scaled.value t.scaled.state
  change t.power.cost+t.product.cost+t.scaled.cost+t.added.cost+counterCost index+8+
    potential height ctx.initial.length width t.added.state ≤ _
  rw [same]
  unfold budget
  dsimp only [t,trace] at *
  omega

theorem state_correct (ctx : Context p height width) (X Z2 : Value) (acc : Acc)
    (coefficient : Int) (index : Nat) (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    Correct p ctx.initial ctx.cubic (execute ctx X Z2 acc coefficient index state).state := by
  let t := trace ctx X Z2 acc coefficient state
  have hp := SchoofPairProductWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid acc.1 Z2 state correct
  have hv := SchoofPairProductWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid acc.2 X t.power.state hp
  have hs := SchoofPairScaleWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid t.power.value coefficient t.product.state hv
  exact SchoofPairLinearWork.add_correct ctx.csharp p ctx.initial ctx.cubic t.product.value t.scaled.value t.scaled.state hs

def manual (ctx : Context p height width) (X Z2 : Value) (acc : Acc) (coefficient : Int) : Acc :=
  let power := SchoofPairProductWork.manual p ctx.initial ctx.cubic acc.1 Z2
  let product := SchoofPairProductWork.manual p ctx.initial ctx.cubic acc.2 X
  let scaled := SchoofPairProductWork.manual p ctx.initial ctx.cubic power (SchoofPairScaleWork.constant p coefficient)
  (power,SchoofPairLinearWork.manualAdd p ctx.initial product scaled)

theorem erases (ctx : Context p height width) (X Z2 : Value) (acc : Acc)
    (coefficient : Int) (index : Nat) (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    (execute ctx X Z2 acc coefficient index state).value=manual ctx X Z2 acc coefficient := by
  let t := trace ctx X Z2 acc coefficient state
  have hp := SchoofPairProductWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid acc.1 Z2 state correct
  have hv := SchoofPairProductWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid acc.2 X t.power.state hp
  have hs := SchoofPairScaleWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid t.power.value coefficient t.product.state hv
  have vp := SchoofPairProductWork.value_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid acc.1 Z2 state correct
  have vv := SchoofPairProductWork.value_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid acc.2 X t.power.state hp
  have vs := SchoofPairScaleWork.value_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid t.power.value coefficient t.product.state hv
  have va := SchoofPairLinearWork.add_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid t.product.value t.scaled.value t.scaled.state hs
  change t.power.value=_ at vp
  change t.product.value=_ at vv
  change t.scaled.value=_ at vs
  change t.added.value=_ at va
  change (t.power.value,t.added.value)=_
  rw [va,vv,vs,vp]
  rfl

omit [Fact (Nat.Prime p)] in
theorem cubic_ready (ctx : Context p height width) (X Z2 : Value) (acc : Acc)
    (coefficient : Int) (index : Nat) (state : State) :
    (execute ctx X Z2 acc coefficient index state).state.cubic.isSome=true := by
  let t := trace ctx X Z2 acc coefficient state
  have preserved (left right : Value) (state : State) :
      (SchoofPairLinearWork.addStep ctx.csharp p ctx.initial left right state).state.cubic=state.cubic := rfl
  change t.added.state.cubic.isSome=true
  rw [show t.added.state.cubic=t.scaled.state.cubic from preserved t.product.value t.scaled.value t.scaled.state]
  exact SchoofPairScaleWork.step_ready ctx.csharp p ctx.initial ctx.cubic t.power.value coefficient t.product.state

end Cryptopals.SEAElkiesKernelRowWork
