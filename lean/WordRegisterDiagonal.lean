import WordSquareDiagonal
import WordRegisterViews

set_option autoImplicit false

/-! Literal self-square/diagonal gadgets, including cached input operands
and both high-word updates. Input registers may be reused after their read. -/
namespace Cryptopals.WordRegisterDiagonal

open WordRegisterMachine P256CarryLimb WordSquareDiagonal

def firstCode (input output high : Nat) : List Instruction :=
  [.mov (.reg input) 0, .mul (.reg 0), .mov (.reg 0) output, .mov (.reg 1) high]

def firstModel (state : State) (input output high : Nat) : State :=
  let p := WordMultiplyAccumulate.product radix (state.registers input) (state.registers input)
  { registers := Function.update (Function.update (Function.update (Function.update state.registers
      0 p.1) 1 p.2) output p.1) high p.2,
    carry := if p.2 = 0 then 0 else 1 }

theorem first_exact (state : State) (input output high : Nat) (separate : [output, high, 0, 1].Nodup) :
    run radix (firstCode input output high) state = firstModel state input output high := by
  simp only [List.nodup_cons, List.mem_cons, List.not_mem_nil, not_or, List.nodup_nil, and_true] at separate
  apply state_ext
  · funext register
    by_cases a : register = output <;> by_cases b : register = high <;>
      by_cases c : register = 0 <;> by_cases d : register = 1 <;>
      simp_all [firstCode, firstModel, run, execute, WordRegisterMachine.read, put,
        WordMultiplyAccumulate.product, eq_comm]
  · simp [firstCode, firstModel, run, execute, WordRegisterMachine.read, put, WordMultiplyAccumulate.product]

def pairCode (input high first second : Nat) : List Instruction :=
  [.mov (.reg input) 0, .mul (.reg 0), .add (.reg high) first, .adc (.reg 0) second,
    .adc (.imm 0) 1, .mov (.reg 1) high]

def pairModel (state : State) (input high first second : Nat) : State :=
  let p := WordMultiplyAccumulate.product radix (state.registers input) (state.registers input)
  let result := pairStep (state.registers input) (state.registers high) (state.registers first) (state.registers second)
  { registers := Function.update (Function.update (Function.update (Function.update (Function.update state.registers
      0 p.1) 1 result.high) first result.first) second result.second) high result.high,
    carry := result.carry }

theorem pair_exact (state : State) (input high first second : Nat) (separate : [high, first, second, 0, 1].Nodup) :
    run radix (pairCode input high first second) state = pairModel state input high first second := by
  simp only [List.nodup_cons, List.mem_cons, List.not_mem_nil, not_or, List.nodup_nil, and_true] at separate
  apply state_ext
  · funext register
    by_cases a : register = high <;> by_cases b : register = first <;> by_cases c : register = second <;>
      by_cases d : register = 0 <;> by_cases e : register = 1 <;>
      simp_all [pairCode, pairModel, pairStep, run, execute, WordRegisterMachine.read, WordRegisterMachine.add,
        put, writeFlag, addStep, WordMultiplyAccumulate.product, Function.update_apply, eq_comm]
  · simp_all [pairCode, pairModel, pairStep, run, execute, WordRegisterMachine.read, WordRegisterMachine.add,
      put, writeFlag, addStep, WordMultiplyAccumulate.product, eq_comm]

def lastCode (input high first second top : Nat) : List Instruction :=
  [.mov (.reg input) 0, .mul (.reg 0), .add (.reg high) first, .adc (.reg 0) second, .adc (.reg 1) top]

def lastModel (state : State) (input high first second top : Nat) : State :=
  let p := WordMultiplyAccumulate.product radix (state.registers input) (state.registers input)
  let result := lastStep (state.registers input) (state.registers high) (state.registers first) (state.registers second) (state.registers top)
  { registers := Function.update (Function.update (Function.update (Function.update (Function.update state.registers
      0 p.1) 1 p.2) first result.first) second result.second) top result.high,
    carry := result.carry }

theorem last_exact (state : State) (input high first second top : Nat) (separate : [high, first, second, top, 0, 1].Nodup) :
    run radix (lastCode input high first second top) state = lastModel state input high first second top := by
  simp only [List.nodup_cons, List.mem_cons, List.not_mem_nil, not_or, List.nodup_nil, and_true] at separate
  apply state_ext
  · funext register
    by_cases a : register = high <;> by_cases b : register = first <;> by_cases c : register = second <;>
      by_cases d : register = top <;> by_cases e : register = 0 <;> by_cases f : register = 1 <;>
      simp_all [lastCode, lastModel, lastStep, run, execute, WordRegisterMachine.read, WordRegisterMachine.add,
        put, writeFlag, addStep, WordMultiplyAccumulate.product, Function.update_apply, eq_comm]
  · simp_all [lastCode, lastModel, lastStep, run, execute, WordRegisterMachine.read, WordRegisterMachine.add,
      put, writeFlag, addStep, WordMultiplyAccumulate.product, eq_comm]

end Cryptopals.WordRegisterDiagonal
