import SEAElkiesKernelLoopWork
import SEAElkiesOriginalImageInputs
import SchoofPointScheduleBounds

set_option autoImplicit false

/-! Complete nonempty-array kernel evaluator. The original full kernel
is independent of the current component modulus. Its raw heights, row
count, reverse/slice work and descending counter bounds are derived. -/
namespace Cryptopals.SEAElkiesKernelPointWork

open SchoofCubicCacheWork SchoofSignedProductWork SchoofUnitCacheLookupWork SchoofPointRuntime
open SEAElkiesOriginalImageInputs

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

structure Trace where
  square : SchoofPairLinearWork.Result
  leading : SchoofPairLinearWork.Result
  rows : SchoofBinaryPowerWork.Step SEAElkiesKernelRowWork.Acc State

def trace {p height width : Nat} (ctx : Context p height width) (low : List Int)
    (leading : Int) (point : Point) (state : State) : Trace :=
  let square := SchoofPairProductWork.step ctx.csharp p ctx.initial ctx.cubic point.z point.z state
  let initial := SchoofPairScaleWork.step ctx.csharp p ctx.initial ctx.cubic SchoofPairPowerWork.one leading square.state
  let rows := SEAElkiesKernelLoopWork.execute ctx point.x square.value low.reverse
    (SchoofPairPowerWork.one,initial.value) initial.state
  ⟨square,initial,rows⟩

def adminCost (count : Nat) : Nat :=
  SchoofSchoolbookWork.charge ((count+1:Nat):Int) 2+SchoofSchoolbookWork.charge count 1+count+12

def adminBudget (counterBits count : Nat) : Nat := (counterBits+3)^2+(counterBits+2)^2+count+12

theorem admin_cost_bound (count counterBits : Nat) (within : (count+1).size ≤ counterBits) :
    adminCost count ≤ adminBudget counterBits count := by
  have lengthWork := SchoofSubtractionRowWork.charge_of_sizes ((count+1:Nat):Int) 2 counterBits 2 within (by decide)
  have smaller : count.size ≤ counterBits := Nat.size_le.mpr
    (lt_of_le_of_lt (by omega : count ≤ count+1) (Nat.size_le.mp within))
  have indexWork := SchoofSubtractionRowWork.charge_of_sizes (count:Int) 1 counterBits 1 smaller (by decide)
  unfold adminCost adminBudget
  norm_num only [Nat.add_assoc] at lengthWork indexWork
  omega

def execute {p height width : Nat} (ctx : Context p height width) (low : List Int)
    (leading : Int) (point : Point) (state : State) : SchoofPairLinearWork.Result :=
  let t := trace ctx low leading point state
  ⟨t.rows.value.2,t.rows.state,t.square.cost+t.leading.cost+t.rows.cost+adminCost low.length+8⟩

def inputBits (low : List Int) (leading : Int) : Nat := cellBits (low++[leading])

def counterBits (low : List Int) : Nat := (low.length+1).size

def budget {p height width : Nat} (ctx : Context p height width) (low : List Int) (leading : Int) : Nat :=
  SchoofPairProductWork.unitBudget height ctx.initial.length width+
    SchoofPairScaleWork.budget height (inputBits low leading) ctx.initial.length width+
      SEAElkiesKernelLoopWork.budget ctx (inputBits low leading) (counterBits low) low.length+
        adminBudget (counterBits low) low.length+8

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem execute_closed (ctx : Context p height width) (low : List Int) (leading : Int)
    (point : Point) (good : SchoofPointScheduleBounds.GoodPoint p height width point)
    (state : State) (valid : BoundedState p height width state) :
    GoodValue p height width (execute ctx low leading point state).value ∧
      BoundedState p height width (execute ctx low leading point state).state ∧
      (execute ctx low leading point state).cost+
        potential height ctx.initial.length width (execute ctx low leading point state).state ≤
        budget ctx low leading+potential height ctx.initial.length width state := by
  let t := trace ctx low leading point state
  have positive : 0 < width := by have := ctx.positive; have := ctx.degreeBound; omega
  have one : GoodValue p height width SchoofPairPowerWork.one :=
    ⟨⟨SchoofCachedPowerWork.one_normalized p,rfl⟩,
      SchoofPairPowerWork.one_bounded p height width (Fact.out : Nat.Prime p).one_lt ctx.within positive⟩
  have hs := SchoofPairProductWork.step_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt
    ctx.within ctx.initial ctx.cubic ctx.initialValid ctx.degreeBound positive ctx.cubicBound
    point.z point.z state good.2.2.2 good.2.2.2 valid
  have squareGood : GoodValue p height width t.square.value :=
    ⟨SchoofPairScaleWork.product_normalized ctx.csharp p (Fact.out : Nat.Prime p).pos
      ctx.initial ctx.cubic point.z point.z state,hs.1⟩
  have leadBound : leading.natAbs.size ≤ inputBits low leading :=
    member_bits (low++[leading]) leading (List.mem_append_right _ (List.mem_singleton_self _))
  have hl := SchoofPairScaleWork.step_closed ctx.csharp p height (inputBits low leading) width
    (Fact.out : Nat.Prime p).one_lt ctx.within ctx.initial ctx.cubic ctx.initialValid ctx.degreeBound
    positive ctx.cubicBound SchoofPairPowerWork.one leading one.2 leadBound t.square.state hs.2.1
  have coefficientBound : ∀ value ∈ low.reverse, value.natAbs.size ≤ inputBits low leading := by
    intro value member
    exact member_bits (low++[leading]) value (List.mem_append_left _ (List.mem_reverse.mp member))
  have countBound : low.reverse.length.size ≤ counterBits low := by
    rw [List.length_reverse]
    exact Nat.size_le.mpr (lt_of_le_of_lt (by omega : low.length ≤ low.length+1)
      (Nat.size_le.mp (Nat.le_refl (low.length+1).size)))
  have hr := SEAElkiesKernelLoopWork.execute_closed ctx (inputBits low leading) (counterBits low)
    point.x t.square.value good.1 squareGood low.reverse coefficientBound countBound
    (SchoofPairPowerWork.one,t.leading.value) ⟨one,hl.2.2.1,hl.1⟩ t.leading.state hl.2.1
  refine ⟨hr.1.2,hr.2.1,?_⟩
  have cs := hs.2.2
  have cl := hl.2.2.2
  have cr := hr.2.2
  have ca := admin_cost_bound low.length (counterBits low) (Nat.le_refl _)
  simp only [List.length_reverse] at cr
  change t.square.cost+t.leading.cost+t.rows.cost+adminCost low.length+8+
    potential height ctx.initial.length width t.rows.state ≤ _
  unfold budget
  dsimp only [t,trace] at *
  omega

theorem state_correct (ctx : Context p height width) (low : List Int) (leading : Int)
    (point : Point) (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    Correct p ctx.initial ctx.cubic (execute ctx low leading point state).state := by
  let t := trace ctx low leading point state
  have hs := SchoofPairProductWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid point.z point.z state correct
  have hl := SchoofPairScaleWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid SchoofPairPowerWork.one leading t.square.state hs
  exact SEAElkiesKernelLoopWork.state_correct ctx point.x t.square.value low.reverse
    (SchoofPairPowerWork.one,t.leading.value) t.leading.state hl

def manual (ctx : Context p height width) (low : List Int) (leading : Int) (point : Point) : Value :=
  let square := SchoofPairProductWork.manual p ctx.initial ctx.cubic point.z point.z
  let initial := SchoofPairProductWork.manual p ctx.initial ctx.cubic SchoofPairPowerWork.one (SchoofPairScaleWork.constant p leading)
  (SEAElkiesKernelLoopWork.manual ctx point.x square low.reverse (SchoofPairPowerWork.one,initial)).2

theorem erases (ctx : Context p height width) (low : List Int) (leading : Int)
    (point : Point) (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    (execute ctx low leading point state).value=manual ctx low leading point := by
  let t := trace ctx low leading point state
  have hs := SchoofPairProductWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid point.z point.z state correct
  have hl := SchoofPairScaleWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid SchoofPairPowerWork.one leading t.square.state hs
  have vs := SchoofPairProductWork.value_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid point.z point.z state correct
  have vl := SchoofPairScaleWork.value_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid SchoofPairPowerWork.one leading t.square.state hs
  have vr := SEAElkiesKernelLoopWork.erases ctx point.x t.square.value low.reverse
    (SchoofPairPowerWork.one,t.leading.value) t.leading.state hl
  change t.square.value=_ at vs
  change t.leading.value=_ at vl
  change t.rows.value=_ at vr
  change t.rows.value.2=_
  rw [vr,vl,vs]
  rfl

omit [Fact (Nat.Prime p)] in
private theorem add_value_length (ctx : Context p height width) (left right : Value) (state : State) :
    (SchoofPairLinearWork.addStep ctx.csharp p ctx.initial left right state).value.1.length ≤ ctx.initial.length ∧
      (SchoofPairLinearWork.addStep ctx.csharp p ctx.initial left right state).value.2.length ≤ ctx.initial.length := by
  exact ⟨SchoofModularSumWork.value_length ctx.csharp p ctx.initial left.1 right.1 state.cache,
    SchoofModularSumWork.value_length ctx.csharp p ctx.initial left.2 right.2
      (SchoofCubicCacheWork.add ctx.csharp p ctx.initial left.1 right.1 state).state.cache⟩

omit [Fact (Nat.Prime p)] in
private theorem loop_value_length (ctx : Context p height width) (X Z2 : Value) (coefficients : List Int)
    (acc : SEAElkiesKernelRowWork.Acc) (state : State)
    (initial : acc.2.1.length ≤ ctx.initial.length ∧ acc.2.2.length ≤ ctx.initial.length) :
    (SEAElkiesKernelLoopWork.execute ctx X Z2 coefficients acc state).value.2.1.length ≤ ctx.initial.length ∧
      (SEAElkiesKernelLoopWork.execute ctx X Z2 coefficients acc state).value.2.2.length ≤ ctx.initial.length := by
  induction coefficients generalizing acc state with
  | nil => exact initial
  | cons coefficient rest ih =>
      let first := SEAElkiesKernelRowWork.execute ctx X Z2 acc coefficient rest.length state
      let t := SEAElkiesKernelRowWork.trace ctx X Z2 acc coefficient state
      exact ih first.value first.state (add_value_length ctx t.product.value t.scaled.value t.scaled.state)

omit [Fact (Nat.Prime p)] in
theorem execute_length (ctx : Context p height width) (low : List Int) (leading : Int)
    (point : Point) (state : State) :
    (execute ctx low leading point state).value.1.length ≤ ctx.initial.length ∧
      (execute ctx low leading point state).value.2.length ≤ ctx.initial.length := by
  let t := trace ctx low leading point state
  have scaleLength (value : Value) (scalar : Int) (state : State) :
      (SchoofPairScaleWork.step ctx.csharp p ctx.initial ctx.cubic value scalar state).value.1.length ≤ ctx.initial.length ∧
        (SchoofPairScaleWork.step ctx.csharp p ctx.initial ctx.cubic value scalar state).value.2.length ≤ ctx.initial.length :=
    SchoofPairPowerWork.step_length ctx.csharp p ctx.initial ctx.cubic value (SchoofPairScaleWork.constant p scalar) state
  exact loop_value_length ctx point.x t.square.value low.reverse
    (SchoofPairPowerWork.one,t.leading.value) t.leading.state
    (scaleLength SchoofPairPowerWork.one leading t.square.state)

end Cryptopals.SEAElkiesKernelPointWork
