import SchoofPointArithmetic

set_option autoImplicit false

/-! Finite source-order arithmetic schedules. Registers hold immutable
coordinate values, while the actual reciprocal/cubic/unit state is threaded
by every instruction. The universal schedule theorem derives every prefix's
canonical operand and cache bounds; no intermediate shape is supplied. -/
namespace Cryptopals.SchoofPointRegisters

open SchoofIntBridge SchoofSignedProductWork SchoofUnitCacheLookupWork
open SchoofPointRuntime SchoofReachedWork

abbrev Value := SchoofPairProductWork.Value
abbrev Registers := Nat → Value

inductive Operation where
  | add (left right : Nat)
  | sub (left right : Nat)
  | mul (left right : Nat)
  | scale (source : Nat) (scalar : Int)
  | coefficient
  | copy (source : Nat)

structure Instruction where
  destination : Nat
  operation : Operation

def GoodRegisters (p height width : Nat) (registers : Registers) : Prop :=
  ∀ index, GoodValue p height width (registers index)

variable {p height width : Nat} [Fact (Nat.Prime p)]

def operationReference (ctx : Context p height width) (input : List Int)
    (registers : Registers) : Operation → Value
  | .add left right => SchoofPairLinearWork.manualAdd p ctx.initial (registers left) (registers right)
  | .sub left right => SchoofPairLinearWork.manualAdd p ctx.initial (registers left)
      (sourceIntegerNeg p (registers right).1,sourceIntegerNeg p (registers right).2)
  | .mul left right => SchoofPairProductWork.manual p ctx.initial ctx.cubic (registers left) (registers right)
  | .scale source scalar => SchoofPairProductWork.manual p ctx.initial ctx.cubic
      (registers source) (SchoofPairScaleWork.constant p scalar)
  | .coefficient => (SchoofCubicCacheWork.manual p ctx.initial input,[])
  | .copy source => registers source

def operationBudget (ctx : Context p height width) : Operation → Nat
  | .add _ _ => SchoofPairLinearWork.addBudget height ctx.initial.length width
  | .sub _ _ => SchoofPairLinearWork.subBudget height ctx.initial.length width
  | .mul _ _ => SchoofPairProductWork.unitBudget height ctx.initial.length width
  | .scale _ scalar => SchoofPairScaleWork.budget height scalar.natAbs.size ctx.initial.length width
  | .coefficient => SchoofPreparationPrimitivesWork.reductionBudget height ctx.initial.length width+2
  | .copy _ => 0

def operate (ctx : Context p height width) (input : List Int) (registers : Registers) :
    Operation → Run Runtime Value Value
  | .add left right => SchoofPointArithmetic.add ctx (registers left) (registers right)
  | .sub left right => SchoofPointArithmetic.sub ctx (registers left) (registers right)
  | .mul left right => SchoofPointArithmetic.mul ctx (registers left) (registers right)
  | .scale source scalar => SchoofPointArithmetic.scale ctx (registers source) scalar
  | .coefficient => SchoofPointArithmetic.coefficientRead ctx input
  | .copy source => pureRun (registers source)

omit [Fact (Nat.Prime p)] in
theorem update_good (registers : Registers) (good : GoodRegisters p height width registers)
    (destination : Nat) (value : Value) (valueGood : GoodValue p height width value) :
    GoodRegisters p height width (Function.update registers destination value) := by
  intro index
  by_cases same : index=destination
  · subst index
    simpa only [Function.update_self] using valueGood
  · simpa only [Function.update_of_ne same] using good index

theorem operate_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (registers : Registers)
    (good : GoodRegisters p height width registers) (operation : Operation) :
    Checked ctx 0 (operationBudget ctx operation) (operate ctx input registers operation)
      (.ok (operationReference ctx input registers operation)) (GoodValue p height width) := by
  cases operation with
  | add left right => exact SchoofPointArithmetic.add_checked ctx _ _ (good left) (good right)
  | sub left right => exact SchoofPointArithmetic.sub_checked ctx _ _ (good left) (good right)
  | mul left right => exact SchoofPointArithmetic.mul_checked ctx _ _ (good left) (good right)
  | scale source scalar => exact SchoofPointArithmetic.scale_checked ctx _ _ (good source) scalar.natAbs.size le_rfl
  | coefficient => exact SchoofPointArithmetic.coefficient_read_checked ctx input inputBound
  | copy source =>
      exact pure_spec (Valid ctx) entries (statePotential ctx) (queryBudget ctx) (registers source)
        (GoodValue p height width) (good source)

def instructionReference (ctx : Context p height width) (input : List Int)
    (instruction : Instruction) (registers : Registers) : Registers :=
  Function.update registers instruction.destination
    (operationReference ctx input registers instruction.operation)

def instructionRun (ctx : Context p height width) (input : List Int)
    (instruction : Instruction) (registers : Registers) : Run Runtime Value Registers :=
  bind (operate ctx input registers instruction.operation)
    (fun value => pureRun (Function.update registers instruction.destination value))

theorem instruction_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (instruction : Instruction) (registers : Registers)
    (good : GoodRegisters p height width registers) :
    Checked ctx 0 (operationBudget ctx instruction.operation+1)
      (instructionRun ctx input instruction registers)
      (.ok (instructionReference ctx input instruction registers)) (GoodRegisters p height width) := by
  have result := checked_bind ctx 0 (operationBudget ctx instruction.operation) 0 0
    (operate ctx input registers instruction.operation)
    (fun value => pureRun (Function.update registers instruction.destination value))
    (.ok (operationReference ctx input registers instruction.operation))
    (fun value => .ok (Function.update registers instruction.destination value))
    (GoodValue p height width) (GoodRegisters p height width)
    (operate_checked ctx input inputBound registers good instruction.operation)
    (fun value valueGood => pure_spec (Valid ctx) entries (statePotential ctx) (queryBudget ctx)
      (Function.update registers instruction.destination value) (GoodRegisters p height width)
      (update_good registers good instruction.destination value valueGood))
  simpa only [instructionRun,instructionReference,Nat.add_zero,Except.bind] using result

def reference (ctx : Context p height width) (input : List Int) :
    List Instruction → Registers → Registers
  | [], registers => registers
  | first::rest, registers => reference ctx input rest (instructionReference ctx input first registers)

def run (ctx : Context p height width) (input : List Int) :
    List Instruction → Registers → Run Runtime Value Registers
  | [], registers => pureRun registers
  | first::rest, registers =>
      bind (instructionRun ctx input first registers) (run ctx input rest)

def budget (ctx : Context p height width) : List Instruction → Nat
  | [] => 0
  | first::rest => operationBudget ctx first.operation+budget ctx rest+2

theorem run_checked (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (program : List Instruction) (registers : Registers)
    (good : GoodRegisters p height width registers) :
    Checked ctx 0 (budget ctx program) (run ctx input program registers)
      (.ok (reference ctx input program registers)) (GoodRegisters p height width) := by
  induction program generalizing registers with
  | nil =>
      exact pure_spec (Valid ctx) entries (statePotential ctx) (queryBudget ctx)
        registers (GoodRegisters p height width) good
  | cons first rest ih =>
      have result := checked_bind ctx 0 (operationBudget ctx first.operation+1) 0 (budget ctx rest)
        (instructionRun ctx input first registers) (run ctx input rest)
        (.ok (instructionReference ctx input first registers))
        (fun next => .ok (reference ctx input rest next))
        (GoodRegisters p height width) (GoodRegisters p height width)
        (instruction_checked ctx input inputBound first registers good)
        (fun next nextGood => ih next nextGood)
      have equation : operationBudget ctx first.operation+1+budget ctx rest+1=
          budget ctx (first::rest) := by
        change _=operationBudget ctx first.operation+budget ctx rest+2
        omega
      simpa only [run,reference,Nat.add_zero,Except.bind,equation] using result

theorem run_erasure (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (program : List Instruction) (registers : Registers)
    (good : GoodRegisters p height width registers) (state : Runtime) (valid : Valid ctx state) :
    (run ctx input program registers state).result=.ok (reference ctx input program registers) :=
  (run_checked ctx input inputBound program registers good state valid).1

theorem run_frame (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (program : List Instruction) (registers : Registers)
    (good : GoodRegisters p height width registers) (state : Runtime) (valid : Valid ctx state) :
    Valid ctx (run ctx input program registers state).state :=
  (run_checked ctx input inputBound program registers good state valid).2.1

theorem run_operands (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (program : List Instruction) (registers : Registers)
    (good : GoodRegisters p height width registers) (state : Runtime) (valid : Valid ctx state) :
    GoodRegisters p height width (reference ctx input program registers) := by
  have checked := run_checked ctx input inputBound program registers good state valid
  exact checked.2.2.2.1 _ checked.1

theorem run_work (ctx : Context p height width) (input : List Int)
    (inputBound : Bounded height width input) (program : List Instruction) (registers : Registers)
    (good : GoodRegisters p height width registers) (state : Runtime) (valid : Valid ctx state) :
    (run ctx input program registers state).cost+
      statePotential ctx (run ctx input program registers state).state ≤ budget ctx program+statePotential ctx state := by
  have work := (run_checked ctx input inputBound program registers good state valid).2.2.2.2
  simpa only [zero_mul,Nat.add_zero] using work

end Cryptopals.SchoofPointRegisters
