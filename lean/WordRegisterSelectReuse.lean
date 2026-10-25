import P256InternalMulTail
import WordRegisterViews

set_option autoImplicit false

/-! Transfer the verified high addition and subtraction/restore to other
source layouts. A saved-equal bank permits omitting redundant copies. -/
namespace Cryptopals.WordRegisterSelectReuse

open WordRegisterMachine WordRegisterViews P256CarryLimb

def copyCode : List Instruction :=
  [.mov (.reg 6) 2, .mov (.reg 7) 3, .mov (.reg 8) 4, .mov (.reg 9) 5]

def suffixCode : List Instruction :=
  [.sub (.imm (radix - 1)) 6, .sbb (.imm (2 ^ 32 - 1)) 7, .sbb (.imm 0) 8,
    .sbb (.imm P256MontgomeryFold.constant) 9, .sbb (.imm 0) 14,
    .cmov (.reg 2) 6, .cmov (.reg 3) 7, .cmov (.reg 4) 8, .cmov (.reg 5) 9]

def addSuffix : List Instruction :=
  [.adc (.reg 2) 6, .adc (.reg 3) 7, .adc (.reg 4) 8, .adc (.reg 5) 9, .adc (.imm 0) 14]

theorem select_partition : P256InternalMulTail.selectCode = copyCode ++ suffixCode := by rfl
theorem add_partition : P256InternalMulTail.addCode = .mov (.imm 0) 14 :: addSuffix := by rfl

theorem mov_unchanged (state : State) (source : Operand) (destination : Nat)
    (same : WordRegisterMachine.read state source = state.registers destination) :
    execute radix state (.mov source destination) = state := by
  simp only [execute, same, put, Function.update_eq_self]

theorem copy_unchanged (state : State) (saved : words4 state 2 3 4 5 = words4 state 6 7 8 9) :
    run radix copyCode state = state := by
  have h0 := congrArg Words.w0 saved
  have h1 := congrArg Words.w1 saved
  have h2 := congrArg Words.w2 saved
  have h3 := congrArg Words.w3 saved
  have m0 := mov_unchanged state (.reg 6) 2 h0.symm
  have m1 := mov_unchanged state (.reg 7) 3 h1.symm
  have m2 := mov_unchanged state (.reg 8) 4 h2.symm
  have m3 := mov_unchanged state (.reg 9) 5 h3.symm
  simp only [copyCode, run, m0, m1, m2, m3]

theorem suffix_exact (state : State) (saved : words4 state 2 3 4 5 = words4 state 6 7 8 9) :
    words4 (run radix suffixCode state) 6 7 8 9 = P256MontgomeryFinish.select (words4 state 6 7 8 9) (state.registers 14) := by
  have source := P256InternalMulTail.select_exact state
  rw [select_partition, run_append, copy_unchanged state saved] at source
  exact source

theorem add_suffix_exact (state : State) (zero : state.carry = 0) (top : state.registers 14 = 0) :
    let next := run radix addSuffix state
    let expected := addChain (words4 state 6 7 8 9) (words4 state 2 3 4 5)
    words4 next 6 7 8 9 = expected.1 ∧ next.registers 14 = expected.2 % radix := by
  have unchanged := mov_unchanged state (.imm 0) 14 top.symm
  have source := P256InternalMulTail.add_exact state zero
  rw [add_partition, run, unchanged] at source
  exact source

theorem select_canonical (state : State) :
    words4 (run radix P256InternalMulTail.selectCode state) 6 7 8 9 =
      P256MontgomeryFinish.select (words4 state 6 7 8 9) (state.registers 14) :=
  P256InternalMulTail.select_exact state

theorem renamed_select (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1) (state : State) :
    words4 (run radix (P256InternalMulTail.selectCode.map (WordRegisterRenaming.instruction mapping)) state)
      (mapping 6) (mapping 7) (mapping 8) (mapping 9) =
      P256MontgomeryFinish.select (words4 state (mapping 6) (mapping 7) (mapping 8) (mapping 9)) (state.registers (mapping 14)) := by
  have viewEq := four_run_transfer radix mapping low high state P256InternalMulTail.selectCode 6 7 8 9
  have law : words4 (run radix P256InternalMulTail.selectCode (WordRegisterRenaming.project mapping state)) 6 7 8 9 =
      P256MontgomeryFinish.select (words4 state (mapping 6) (mapping 7) (mapping 8) (mapping 9)) (state.registers (mapping 14)) := by
    rw [select_canonical, four_rename]
    rfl
  exact viewEq.trans law

theorem renamed_suffix (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1) (state : State)
    (saved : words4 state (mapping 2) (mapping 3) (mapping 4) (mapping 5) =
      words4 state (mapping 6) (mapping 7) (mapping 8) (mapping 9)) :
    words4 (run radix (suffixCode.map (WordRegisterRenaming.instruction mapping)) state)
      (mapping 6) (mapping 7) (mapping 8) (mapping 9) =
      P256MontgomeryFinish.select (words4 state (mapping 6) (mapping 7) (mapping 8) (mapping 9)) (state.registers (mapping 14)) := by
  have viewEq := four_run_transfer radix mapping low high state suffixCode 6 7 8 9
  have law : words4 (run radix suffixCode (WordRegisterRenaming.project mapping state)) 6 7 8 9 =
      P256MontgomeryFinish.select (words4 state (mapping 6) (mapping 7) (mapping 8) (mapping 9)) (state.registers (mapping 14)) := by
    rw [suffix_exact (WordRegisterRenaming.project mapping state) saved, four_rename]
    rfl
  exact viewEq.trans law

theorem renamed_add (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State) (zero : state.carry = 0) :
    let next := run radix (P256InternalMulTail.addCode.map (WordRegisterRenaming.instruction mapping)) state
    let expected := addChain (words4 state (mapping 6) (mapping 7) (mapping 8) (mapping 9))
      (words4 state (mapping 2) (mapping 3) (mapping 4) (mapping 5))
    words4 next (mapping 6) (mapping 7) (mapping 8) (mapping 9) = expected.1 ∧ next.registers (mapping 14) = expected.2 % radix := by
  have projected := WordRegisterRenaming.run_project radix mapping mapping.injective low high state P256InternalMulTail.addCode
  have law := P256InternalMulTail.add_exact (WordRegisterRenaming.project mapping state) zero
  rw [← projected] at law
  exact law

theorem renamed_add_suffix (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (state : State) (zero : state.carry = 0) (top : state.registers (mapping 14) = 0) :
    let next := run radix (addSuffix.map (WordRegisterRenaming.instruction mapping)) state
    let expected := addChain (words4 state (mapping 6) (mapping 7) (mapping 8) (mapping 9))
      (words4 state (mapping 2) (mapping 3) (mapping 4) (mapping 5))
    words4 next (mapping 6) (mapping 7) (mapping 8) (mapping 9) = expected.1 ∧ next.registers (mapping 14) = expected.2 % radix := by
  have projected := WordRegisterRenaming.run_project radix mapping mapping.injective low high state addSuffix
  have law := add_suffix_exact (WordRegisterRenaming.project mapping state) zero top
  rw [← projected] at law
  exact law

theorem add_chain_comm (left right : Words) : addChain left right = addChain right left := by
  simp only [addChain, addStep, Nat.add_comm, Nat.add_assoc]

theorem finish_comm (left right : Words) : P256MontgomeryFinish.finish left right = P256MontgomeryFinish.finish right left := by
  dsimp only [P256MontgomeryFinish.finish]
  rw [add_chain_comm left right]

end Cryptopals.WordRegisterSelectReuse
