import SchoofPointRuntime

set_option autoImplicit false

/-! Complete arithmetic leaves used by projective programs. Every rule
derives its actual returned value, bounded canonical shape and joint cache
invariant. The curve-coefficient read preserves the hosts' different work. -/
namespace Cryptopals.SchoofPointArithmetic

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofCubicCacheWork SchoofPairLinearWork SchoofUnitCacheLookupWork
open SchoofPointRuntime SchoofReachedWork

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

def add (ctx : Context p height width) (left right : Value) : Run Runtime Value Value :=
  liftArithmetic (addStep ctx.csharp p ctx.initial left right)

theorem add_checked (ctx : Context p height width) (left right : Value)
    (hl : GoodValue p height width left) (hr : GoodValue p height width right) :
    Checked ctx 0 (addBudget height ctx.initial.length width) (add ctx left right)
      (.ok (manualAdd p ctx.initial left right)) (GoodValue p height width) := by
  apply lift_checked
  intro state valid correct
  have closed := add_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt ctx.within
    ctx.initial ctx.initialValid ctx.degreeBound (by have := ctx.positive; have := ctx.degreeBound; omega)
    left right state hl.2 hr.2 valid
  refine ⟨⟨add_normalized ctx.csharp p (Fact.out : Nat.Prime p).pos ctx.initial left right state,closed.1⟩,
    closed.2.1,add_correct ctx.csharp p ctx.initial ctx.cubic left right state correct,
    add_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid left right state correct,?_⟩
  rw [SchoofPairLinearWork.add_potential]
  exact Nat.add_le_add_right closed.2.2 _

def neg (ctx : Context p height width) (value : Value) : Run Runtime Value Value :=
  liftArithmetic (negStep ctx.csharp p value)

theorem neg_checked (ctx : Context p height width) (value : Value)
    (good : GoodValue p height width value) :
    Checked ctx 0 (negBudget height width) (neg ctx value)
      (.ok (sourceIntegerNeg p value.1,sourceIntegerNeg p value.2)) (GoodValue p height width) := by
  apply lift_checked
  intro state valid correct
  have closed := neg_closed ctx.csharp p height width (Fact.out : Nat.Prime p).pos ctx.within
    value state good.1 good.2
  exact ⟨⟨closed.2.1,closed.1⟩,valid,correct,
    neg_manual ctx.csharp p (Fact.out : Nat.Prime p).pos value state good.1,
    Nat.add_le_add_right closed.2.2 _⟩

def sub (ctx : Context p height width) (left right : Value) : Run Runtime Value Value :=
  liftArithmetic (subStep ctx.csharp p ctx.initial left right)

theorem sub_checked (ctx : Context p height width) (left right : Value)
    (hl : GoodValue p height width left) (hr : GoodValue p height width right) :
    Checked ctx 0 (subBudget height ctx.initial.length width) (sub ctx left right)
      (.ok (manualAdd p ctx.initial left (sourceIntegerNeg p right.1,sourceIntegerNeg p right.2)))
      (GoodValue p height width) := by
  apply lift_checked
  intro state valid correct
  have closed := sub_closed ctx.csharp p height width (Fact.out : Nat.Prime p).one_lt ctx.within
    ctx.initial ctx.initialValid ctx.degreeBound (by have := ctx.positive; have := ctx.degreeBound; omega)
    left right state hl.2 hr.2 hr.1 valid
  refine ⟨⟨closed.2.2.1,closed.1⟩,closed.2.1,
    sub_correct ctx.csharp p ctx.initial ctx.cubic left right state correct,
    sub_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid left right state hr.1 correct,?_⟩
  rw [sub_potential]
  exact Nat.add_le_add_right closed.2.2.2 _

def mul (ctx : Context p height width) (left right : Value) : Run Runtime Value Value :=
  liftArithmetic (SchoofPairProductWork.step ctx.csharp p ctx.initial ctx.cubic left right)

theorem mul_checked (ctx : Context p height width) (left right : Value)
    (hl : GoodValue p height width left) (hr : GoodValue p height width right) :
    Checked ctx 0 (SchoofPairProductWork.unitBudget height ctx.initial.length width) (mul ctx left right)
      (.ok (SchoofPairProductWork.manual p ctx.initial ctx.cubic left right)) (GoodValue p height width) := by
  apply lift_checked
  intro state valid correct
  have closed := SchoofPairProductWork.step_closed ctx.csharp p height width
    (Fact.out : Nat.Prime p).one_lt ctx.within ctx.initial ctx.cubic ctx.initialValid ctx.degreeBound
    (by have := ctx.positive; have := ctx.degreeBound; omega) ctx.cubicBound left right state hl.2 hr.2 valid
  exact ⟨⟨SchoofPairScaleWork.product_normalized ctx.csharp p (Fact.out : Nat.Prime p).pos
      ctx.initial ctx.cubic left right state,closed.1⟩,closed.2.1,
    SchoofPairProductWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid left right state correct,
    SchoofPairProductWork.value_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid left right state correct,
    closed.2.2⟩

def scale (ctx : Context p height width) (value : Value) (scalar : Int) : Run Runtime Value Value :=
  liftArithmetic (SchoofPairScaleWork.step ctx.csharp p ctx.initial ctx.cubic value scalar)

theorem scale_checked (ctx : Context p height width) (value : Value) (scalar : Int)
    (good : GoodValue p height width value) (inputHeight : Nat) (scalarBits : scalar.natAbs.size ≤ inputHeight) :
    Checked ctx 0 (SchoofPairScaleWork.budget height inputHeight ctx.initial.length width) (scale ctx value scalar)
      (.ok (SchoofPairProductWork.manual p ctx.initial ctx.cubic value (SchoofPairScaleWork.constant p scalar)))
      (GoodValue p height width) := by
  apply lift_checked
  intro state valid correct
  have closed := SchoofPairScaleWork.step_closed ctx.csharp p height inputHeight width
    (Fact.out : Nat.Prime p).one_lt ctx.within ctx.initial ctx.cubic ctx.initialValid ctx.degreeBound
    (by have := ctx.positive; have := ctx.degreeBound; omega) ctx.cubicBound value scalar good.2 scalarBits state valid
  exact ⟨⟨closed.2.2.1,closed.1⟩,closed.2.1,
    SchoofPairScaleWork.step_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid value scalar state correct,
    SchoofPairScaleWork.value_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid value scalar state correct,
    closed.2.2.2⟩

def literalZero (value : Value) : Run Runtime Value Bool :=
  fun state => ⟨.ok (decide (value=([],[]))),state,equalityCost value ([],[])+2⟩

theorem literal_zero_checked (ctx : Context p height width) (value : Value)
    (good : GoodValue p height width value) :
    Checked ctx 0 (equalityBudget height width+2) (literalZero value)
      (.ok (decide (value=([],[])))) (fun _ => True) := by
  intro state hs
  have work := zero_cost_bound p height width (Fact.out : Nat.Prime p).pos ctx.within value good
  refine ⟨rfl,hs,by simp [literalZero,entries],by simp,?_⟩
  change equalityCost value ([],[])+2+statePotential ctx state ≤
    equalityBudget height width+2+0*queryBudget ctx (entries state+0)+statePotential ctx state
  omega

def coefficientStep (ctx : Context p height width) (input : List Int) (state : State) : Result :=
  if ctx.csharp then
    let actual := SchoofPreparationPrimitivesWork.reduce true p ctx.initial input state
    ⟨(actual.value,[]),actual.state,actual.cost+2⟩
  else ⟨(SchoofCubicCacheWork.manual p ctx.initial input,[]),state,2⟩

def coefficientRead (ctx : Context p height width) (input : List Int) : Run Runtime Value Value :=
  liftArithmetic (coefficientStep ctx input)

theorem coefficient_read_checked (ctx : Context p height width) (input : List Int)
    (bounded : Bounded height width input) :
    Checked ctx 0 (SchoofPreparationPrimitivesWork.reductionBudget height ctx.initial.length width+2)
      (coefficientRead ctx input) (.ok (SchoofCubicCacheWork.manual p ctx.initial input,[]))
      (GoodValue p height width) := by
  apply lift_checked
  intro state valid correct
  have reduced := SchoofPreparationPrimitivesWork.reduce_closed ctx.csharp p height width
    (Fact.out : Nat.Prime p).one_lt ctx.within ctx.initial input ctx.initialValid ctx.degreeBound
    (by have := ctx.positive; have := ctx.degreeBound; omega) bounded state valid
  have canonical := SchoofPreparationPrimitivesWork.reduce_canonical ctx.csharp p (Fact.out : Nat.Prime p).pos ctx.initial input state
  have manual := SchoofPreparationPrimitivesWork.reduce_manual ctx.csharp p ctx.initial ctx.cubic input ctx.initialValid state correct
  have zero := zero_good p height width
  have manualCanonical := canonical
  rw [manual] at manualCanonical
  have manualBound := reduced.1
  rw [manual] at manualBound
  have emptyCanonical : normalizeFieldArray p []=[] := zero.1.1
  have emptyBound : Bounded height width [] := zero.2.1
  cases policy : ctx.csharp with
  | false =>
      dsimp only [coefficientStep]
      rw [ite_eq_right (by simp only [policy,Bool.false_eq_true,not_false_eq_true])]
      exact ⟨⟨⟨manualCanonical,emptyCanonical⟩,manualBound,emptyBound⟩,valid,correct,rfl,by dsimp only; omega⟩
  | true =>
      rw [policy] at reduced canonical manual
      simp only [coefficientStep,policy,↓reduceIte]
      refine ⟨⟨⟨canonical,emptyCanonical⟩,reduced.1,emptyBound⟩,reduced.2.1,
        SchoofPreparationPrimitivesWork.reduce_correct true p ctx.initial ctx.cubic input state correct,
        congrArg (fun v : List Int => (v,([] : List Int))) manual,?_⟩
      rw [SchoofPreparationPrimitivesWork.reduce_potential]
      have work := reduced.2.2
      omega

end Cryptopals.SchoofPointArithmetic
