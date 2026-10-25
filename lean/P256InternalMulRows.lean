import P256InternalMulProgram
import WordRegisterMac
import P256MontgomeryProduct

set_option autoImplicit false

/-! Register-bank refinement of all four literal product rows. Scratch
registers and incoming flags are unrestricted: each cell overwrites them
before use. The final high-word MOV may reuse its exhausted input register. -/
namespace Cryptopals.P256InternalMulRows

open WordRegisterMachine P256CarryLimb

structure Bank where
  low : Words
  high : Words
  right : Words

def view (state : State) : Bank :=
  ⟨⟨state.registers 2, state.registers 3, state.registers 4, state.registers 5⟩,
    ⟨state.registers 6, state.registers 7, state.registers 8, state.registers 9⟩,
    ⟨state.registers 10, state.registers 11, state.registers 12, state.registers 13⟩⟩

def row0 (bank : Bank) : Bank :=
  let a := bank.high.w0
  let b := bank.right
  let c0 := WordMultiplyAccumulate.product radix a b.w0
  let c1 := WordRegisterMac.shortValue radix a b.w1 c0.2
  let c2 := WordRegisterMac.shortValue radix a b.w2 c1.2
  let c3 := WordRegisterMac.shortValue radix a b.w3 c2.2
  ⟨⟨c0.1, c1.1, c2.1, c3.1⟩, ⟨c3.2, bank.high.w1, bank.high.w2, bank.high.w3⟩, b⟩

def row1 (bank : Bank) : Bank :=
  let a := bank.high.w1
  let b := bank.right
  let c0 := WordRegisterMac.shortValue radix a b.w0 bank.low.w1
  let c1 := WordMultiplyAccumulate.mac radix a b.w1 bank.low.w2 c0.2
  let c2 := WordMultiplyAccumulate.mac radix a b.w2 bank.low.w3 c1.2
  let c3 := WordMultiplyAccumulate.mac radix a b.w3 bank.high.w0 c2.2
  ⟨⟨bank.low.w0, c0.1, c1.1, c2.1⟩, ⟨c3.1, c3.2, bank.high.w2, bank.high.w3⟩, b⟩

def row2 (bank : Bank) : Bank :=
  let a := bank.high.w2
  let b := bank.right
  let c0 := WordRegisterMac.shortValue radix a b.w0 bank.low.w2
  let c1 := WordMultiplyAccumulate.mac radix a b.w1 bank.low.w3 c0.2
  let c2 := WordMultiplyAccumulate.mac radix a b.w2 bank.high.w0 c1.2
  let c3 := WordMultiplyAccumulate.mac radix a b.w3 bank.high.w1 c2.2
  ⟨⟨bank.low.w0, bank.low.w1, c0.1, c1.1⟩, ⟨c2.1, c3.1, c3.2, bank.high.w3⟩, b⟩

def row3 (bank : Bank) : Bank :=
  let a := bank.high.w3
  let b := bank.right
  let c0 := WordRegisterMac.shortValue radix a b.w0 bank.low.w3
  let c1 := WordMultiplyAccumulate.mac radix a b.w1 bank.high.w0 c0.2
  let c2 := WordMultiplyAccumulate.mac radix a b.w2 bank.high.w1 c1.2
  let c3 := WordMultiplyAccumulate.mac radix a b.w3 bank.high.w2 c2.2
  ⟨⟨bank.low.w0, bank.low.w1, bank.low.w2, c0.1⟩, ⟨c1.1, c2.1, c3.1, c3.2⟩, b⟩

theorem row0_code : P256InternalMulProgram.row0 =
    [.mov (.reg 6) 0, .mul (.reg 10), .mov (.reg 0) 2, .mov (.reg 1) 3] ++
    WordRegisterMac.shortCode 6 11 3 ++ [.mov (.reg 1) 4] ++
    WordRegisterMac.shortCode 6 12 4 ++ [.mov (.reg 1) 5] ++
    WordRegisterMac.shortCode 6 13 5 ++ [.mov (.reg 1) 6] := by rfl

theorem row1_code : P256InternalMulProgram.row1 =
    WordRegisterMac.shortCode 7 10 3 ++ [.mov (.reg 1) 14] ++
    WordRegisterMac.fullCode 7 11 4 14 ++ [.mov (.reg 1) 14] ++
    WordRegisterMac.fullCode 7 12 5 14 ++ [.mov (.reg 1) 14] ++
    WordRegisterMac.fullCode 7 13 6 14 ++ [.mov (.reg 1) 7] := by rfl

theorem row2_code : P256InternalMulProgram.row2 =
    WordRegisterMac.shortCode 8 10 4 ++ [.mov (.reg 1) 14] ++
    WordRegisterMac.fullCode 8 11 5 14 ++ [.mov (.reg 1) 14] ++
    WordRegisterMac.fullCode 8 12 6 14 ++ [.mov (.reg 1) 14] ++
    WordRegisterMac.fullCode 8 13 7 14 ++ [.mov (.reg 1) 8] := by rfl

theorem row3_code : P256InternalMulProgram.row3 =
    WordRegisterMac.shortCode 9 10 5 ++ [.mov (.reg 1) 14] ++
    WordRegisterMac.fullCode 9 11 6 14 ++ [.mov (.reg 1) 14] ++
    WordRegisterMac.fullCode 9 12 7 14 ++ [.mov (.reg 1) 14] ++
    WordRegisterMac.fullCode 9 13 8 14 ++ [.mov (.reg 1) 9] := by rfl

theorem row0_exact (state : State) : view (run radix P256InternalMulProgram.row0 state) = row0 (view state) := by
  rw [row0_code]
  simp (disch := decide) only [run_append, WordRegisterMac.short_exact]
  simp [view, row0, WordRegisterMac.shortModel, run, execute, WordRegisterMachine.read, put,
    WordMultiplyAccumulate.product]

theorem row1_exact (state : State) : view (run radix P256InternalMulProgram.row1 state) = row1 (view state) := by
  rw [row1_code]
  simp (disch := decide) only [run_append, WordRegisterMac.full_exact, WordRegisterMac.short_exact]
  simp [view, row1, WordRegisterMac.model, WordRegisterMac.shortModel, run, execute, WordRegisterMachine.read, put]

theorem row2_exact (state : State) : view (run radix P256InternalMulProgram.row2 state) = row2 (view state) := by
  rw [row2_code]
  simp (disch := decide) only [run_append, WordRegisterMac.full_exact, WordRegisterMac.short_exact]
  simp [view, row2, WordRegisterMac.model, WordRegisterMac.shortModel, run, execute, WordRegisterMachine.read, put]

theorem row3_exact (state : State) : view (run radix P256InternalMulProgram.row3 state) = row3 (view state) := by
  rw [row3_code]
  simp (disch := decide) only [run_append, WordRegisterMac.full_exact, WordRegisterMac.short_exact]
  simp [view, row3, WordRegisterMac.model, WordRegisterMac.shortModel, run, execute, WordRegisterMachine.read, put]

end Cryptopals.P256InternalMulRows
