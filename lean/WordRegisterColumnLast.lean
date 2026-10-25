import WordProductColumn
import WordRegisterViews

set_option autoImplicit false

/-! The accumulated column's last seven instructions: both low additions,
the first high carry update, the existing fifth word and sixth carry word. -/
namespace Cryptopals.WordRegisterColumnLast

open WordRegisterMachine P256CarryLimb

def code : List Instruction :=
  [.mov (.reg 18) 0, .mul (.reg 10), .add (.reg 11) 7, .adc (.imm 0) 1,
    .add (.reg 0) 7, .adc (.reg 1) 8, .adc (.imm 0) 9]

def prepareCode : List Instruction :=
  [.mov (.reg 18) 0, .mul (.reg 10), .add (.reg 11) 7, .adc (.imm 0) 1]
def tailCode : List Instruction := [.add (.reg 0) 7, .adc (.reg 1) 8, .adc (.imm 0) 9]

def prepareModel (state : State) : State :=
  let p := WordMultiplyAccumulate.product radix (state.registers 18) (state.registers 10)
  let first := addStep (state.registers 7) (state.registers 11) 0
  { registers := Function.update (Function.update (Function.update state.registers 0 p.1)
      7 first.1) 1 ((p.2 + first.2) % radix),
    carry := (p.2 + first.2) / radix }

def tailModel (state : State) : State :=
  let low := addStep (state.registers 7) (state.registers 0) 0
  let high := addStep (state.registers 8) (state.registers 1) low.2
  let top := addStep 0 0 high.2
  { registers := Function.update (Function.update (Function.update state.registers 7 low.1) 8 high.1) 9 top.1,
    carry := top.2 }

def model (state : State) : State := tailModel (prepareModel state)

theorem prepare_exact (state : State) : run radix prepareCode state = prepareModel state := by
  apply state_ext
  · funext index
    by_cases a : index = 0 <;> by_cases b : index = 1 <;> by_cases c : index = 7 <;>
      simp_all [prepareCode, run, execute, WordRegisterMachine.read, WordRegisterMachine.add, put, writeFlag,
        prepareModel, WordMultiplyAccumulate.product, addStep]
  · simp [prepareCode, run, execute, WordRegisterMachine.read, WordRegisterMachine.add, put, writeFlag,
      prepareModel, WordMultiplyAccumulate.product, addStep]

theorem tail_exact (state : State) (zero : state.registers 9 = 0) : run radix tailCode state = tailModel state := by
  apply state_ext
  · funext index
    by_cases a : index = 7 <;> by_cases b : index = 8 <;> by_cases c : index = 9 <;>
      simp_all [tailCode, run, execute, WordRegisterMachine.read, WordRegisterMachine.add, writeFlag,
        tailModel, addStep]
  · simp [tailCode, run, execute, WordRegisterMachine.read, WordRegisterMachine.add, writeFlag,
      tailModel, addStep, zero]

theorem source_exact (state : State) (zero : state.registers 9 = 0) : run radix code state = model state := by
  have partition : code = prepareCode ++ tailCode := by rfl
  rw [partition, run_append, prepare_exact, tail_exact _ (by simp [prepareModel, zero])]
  rfl

end Cryptopals.WordRegisterColumnLast
