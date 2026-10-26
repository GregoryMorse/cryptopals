import SchoofPointSchedules

set_option autoImplicit false

/-! Complete generated bounds for each reached straight-line source block.
A subsequent certified zero query composes the actual arithmetic state and
reached work, including a split at that query. Full point/control loops are
separate consumers of these block theorems. -/
namespace Cryptopals.SchoofPointScheduleBounds

open SchoofSignedProductWork SchoofUnitCacheLookupWork
open SchoofPointRuntime SchoofReachedWork SchoofPointRegisters SchoofPointSchedules

abbrev Value := SchoofPairProductWork.Value
abbrev Point := SchoofProjective.Point Value

def GoodPoint (p height width : Nat) (point : Point) : Prop :=
  GoodValue p height width point.x ∧ GoodValue p height width point.y ∧ GoodValue p height width point.z

variable {p height width : Nat} [Fact (Nat.Prime p)]

omit [Fact (Nat.Prime p)] in
theorem point_at_good (registers : Registers) (good : GoodRegisters p height width registers) (x y z : Nat) :
    GoodPoint p height width (pointAt registers x y z) :=
  ⟨good x,good y,good z⟩

omit [Fact (Nat.Prime p)] in
theorem budget_append (ctx : Context p height width) (left right : List Instruction) :
    budget ctx (left++right)=budget ctx left+budget ctx right := by
  induction left with
  | nil => simp only [List.nil_append,budget,Nat.zero_add]
  | cons first rest ih =>
      change operationBudget ctx first.operation+budget ctx (rest++right)+2=
        operationBudget ctx first.operation+budget ctx rest+2+budget ctx right
      rw [ih]
      omega

omit [Fact (Nat.Prime p)] in
theorem double_budget (ctx : Context p height width) :
    budget ctx doubleBody=
      10*SchoofPairProductWork.unitBudget height ctx.initial.length width+
      SchoofPairLinearWork.addBudget height ctx.initial.length width+
      3*SchoofPairLinearWork.subBudget height ctx.initial.length width+
      3*SchoofPairScaleWork.budget height 2 ctx.initial.length width+
      SchoofPairScaleWork.budget height 3 ctx.initial.length width+
      SchoofPairScaleWork.budget height 4 ctx.initial.length width+
      SchoofPreparationPrimitivesWork.reductionBudget height ctx.initial.length width+42 := by
  simp only [doubleBody,budget,operationBudget]
  ring_nf
  rw [show Nat.size 2=2 by decide,show Nat.size 3=2 by decide,show Nat.size 4=3 by decide,show Nat.size 8=4 by decide]
  ring

omit [Fact (Nat.Prime p)] in
theorem csharp_front_budget (ctx : Context p height width) :
    budget ctx csharpFront=
      8*SchoofPairProductWork.unitBudget height ctx.initial.length width+
      2*SchoofPairLinearWork.subBudget height ctx.initial.length width+20 := by
  simp only [csharpFront,budget,operationBudget]
  ring

omit [Fact (Nat.Prime p)] in
theorem distinct_tail_budget (ctx : Context p height width) :
    budget ctx distinctTail=
      8*SchoofPairProductWork.unitBudget height ctx.initial.length width+
      4*SchoofPairLinearWork.subBudget height ctx.initial.length width+
      SchoofPairScaleWork.budget height 2 ctx.initial.length width+26 := by
  simp only [distinctTail,budget,operationBudget]
  ring_nf
  rw [show Nat.size 2=2 by decide]

omit [Fact (Nat.Prime p)] in
theorem python_h_budget (ctx : Context p height width) :
    budget ctx pythonH=4*SchoofPairProductWork.unitBudget height ctx.initial.length width+
      SchoofPairLinearWork.subBudget height ctx.initial.length width+10 := by
  simp only [pythonH,budget,operationBudget]
  ring

omit [Fact (Nat.Prime p)] in
theorem python_r_budget (ctx : Context p height width) :
    budget ctx pythonR=4*SchoofPairProductWork.unitBudget height ctx.initial.length width+
      SchoofPairLinearWork.subBudget height ctx.initial.length width+10 := by
  simp only [pythonR,budget,operationBudget]
  ring

omit [Fact (Nat.Prime p)] in
theorem same_x_budget (ctx : Context p height width) :
    budget ctx sameX=4*SchoofPairProductWork.unitBudget height ctx.initial.length width+
      SchoofPairLinearWork.subBudget height ctx.initial.length width+10 := by
  simp only [sameX,budget,operationBudget]
  ring

omit [Fact (Nat.Prime p)] in
theorem same_y_budget (ctx : Context p height width) :
    budget ctx sameY=4*SchoofPairProductWork.unitBudget height ctx.initial.length width+
      SchoofPairLinearWork.subBudget height ctx.initial.length width+10 := by
  simp only [sameY,budget,operationBudget]
  ring

def pointRun (ctx : Context p height width) (input : List Int) (program : List Instruction)
    (registers : Registers) (x y z : Nat) : Run Runtime Value Point :=
  bind (run ctx input program registers) (fun next => pureRun (pointAt next x y z))

theorem point_run_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (program : List Instruction) (registers : Registers)
    (good : GoodRegisters p height width registers) (x y z : Nat) :
    Checked ctx 0 (budget ctx program+1) (pointRun ctx input program registers x y z)
      (.ok (pointAt (reference ctx input program registers) x y z)) (GoodPoint p height width) := by
  have result := checked_bind ctx 0 (budget ctx program) 0 0
    (run ctx input program registers) (fun next => pureRun (pointAt next x y z))
    (.ok (reference ctx input program registers)) (fun next => .ok (pointAt next x y z))
    (GoodRegisters p height width) (GoodPoint p height width)
    (run_checked ctx input inputBound program registers good)
    (fun next nextGood => pure_spec (Valid ctx) entries (statePotential ctx) (queryBudget ctx)
      (pointAt next x y z) (GoodPoint p height width) (point_at_good next nextGood x y z))
  simpa only [pointRun,Nat.add_zero,Except.bind] using result

theorem double_body_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (registers : Registers)
    (good : GoodRegisters p height width registers) :
    Checked ctx 0 (budget ctx doubleBody+1) (pointRun ctx input doubleBody registers 23 27 29)
      (.ok (SchoofIntegerProjective.doubleFormula (manualArithmetic ctx)
        (SchoofCubicCacheWork.manual p ctx.initial input,[]) (pointAt registers 0 1 2)))
      (GoodPoint p height width) := by
  simpa only [double_reference] using point_run_checked ctx input inputBound doubleBody registers good 23 27 29

theorem distinct_body_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (registers : Registers)
    (good : GoodRegisters p height width registers) :
    Checked ctx 0 (budget ctx (csharpFront++distinctTail)+1)
      (pointRun ctx input (csharpFront++distinctTail) registers 26 30 32)
      (.ok (SchoofIntegerProjective.addDistinctFormula (manualArithmetic ctx)
        (pointAt registers 0 1 2) (pointAt registers 3 4 5))) (GoodPoint p height width) := by
  simpa only [distinct_reference] using point_run_checked ctx input inputBound
    (csharpFront++distinctTail) registers good 26 30 32

noncomputable def probe (ctx : Context p height width) (input : List Int)
    (program : List Instruction) (registers : Registers) (index : Nat) : Run Runtime Value Bool :=
  bind (run ctx input program registers) (fun next => query ctx (next index))

theorem probe_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (program : List Instruction) (registers : Registers)
    (good : GoodRegisters p height width registers) (index : Nat) :
    Checked ctx 1 (budget ctx program+1) (probe ctx input program registers index)
      (optionResult (reference ctx input program registers index)
        (uncached ctx (reference ctx input program registers index))) (fun _ => True) := by
  have result := checked_bind ctx 0 (budget ctx program) 1 0
    (run ctx input program registers) (fun next => query ctx (next index))
    (.ok (reference ctx input program registers))
    (fun next => optionResult (next index) (uncached ctx (next index)))
    (GoodRegisters p height width) (fun _ => True)
    (run_checked ctx input inputBound program registers good)
    (fun next nextGood => query_checked ctx (next index) (nextGood index))
  simpa only [probe,Nat.add_zero,Nat.zero_add,Except.bind] using result

theorem probe_exact (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (program : List Instruction) (registers : Registers)
    (good : GoodRegisters p height width registers) (index : Nat) (state : Runtime) (valid : Valid ctx state) :
    probe ctx input program registers index state=
      ⟨(query ctx (reference ctx input program registers index) (run ctx input program registers state).state).result,
       (query ctx (reference ctx input program registers index) (run ctx input program registers state).state).state,
       (run ctx input program registers state).cost+
         (query ctx (reference ctx input program registers index) (run ctx input program registers state).state).cost+1⟩ :=
  bind_returned (run ctx input program registers) (fun next => query ctx (next index))
    state (reference ctx input program registers) (run_erasure ctx input inputBound program registers good state valid)

theorem csharp_h_probe_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (registers : Registers)
    (good : GoodRegisters p height width registers) :
    Checked ctx 1 (budget ctx csharpFront+1) (probe ctx input csharpFront registers 18)
      (optionResult (SchoofIntegerProjective.crossX (manualArithmetic ctx)
        (pointAt registers 0 1 2) (pointAt registers 3 4 5))
        (uncached ctx (SchoofIntegerProjective.crossX (manualArithmetic ctx)
          (pointAt registers 0 1 2) (pointAt registers 3 4 5)))) (fun _ => True) := by
  simpa only [csharp_h_reference] using probe_checked ctx input inputBound csharpFront registers good 18

theorem python_h_probe_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (registers : Registers)
    (good : GoodRegisters p height width registers) :
    Checked ctx 1 (budget ctx pythonH+1) (probe ctx input pythonH registers 14)
      (optionResult (SchoofIntegerProjective.crossX (manualArithmetic ctx)
        (pointAt registers 0 1 2) (pointAt registers 3 4 5))
        (uncached ctx (SchoofIntegerProjective.crossX (manualArithmetic ctx)
          (pointAt registers 0 1 2) (pointAt registers 3 4 5)))) (fun _ => True) := by
  simpa only [python_h_reference] using probe_checked ctx input inputBound pythonH registers good 14

end Cryptopals.SchoofPointScheduleBounds
