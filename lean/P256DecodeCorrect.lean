import P256DecodeReduction
import WordRegisterZeroSelect
import WordRegisterBounds

set_option autoImplicit false

/-! Every literal public decoder instruction refines the manual four-fold
decoder on all bounded raw input words, including fixed word transfers. -/
namespace Cryptopals.P256DecodeCorrect

open WordRegisterMachine WordRegisterViews P256CarryLimb

theorem program_partition : P256DecodeProgram.program = P256DecodeProgram.loads ++ P256DecodeReduction.code ++
    P256DecodeProgram.select ++ P256DecodeProgram.stores := by
  simpa only [P256DecodeReduction.code, P256DecodeReduction.step0, P256DecodeReduction.step1,
    P256DecodeReduction.step2, List.append_assoc] using P256DecodeProgram.partition_exact

theorem loads_exact (state : State) :
    words4 (run radix P256DecodeProgram.loads state) 4 5 6 7 = words4 state 15 16 17 18 ∧
      (run radix P256DecodeProgram.loads state).registers 8 = 0 := ⟨rfl, rfl⟩

theorem stores_exact (state : State) :
    words4 (run radix P256DecodeProgram.stores state) 23 24 25 26 = words4 state 8 9 4 5 := by
  simp [P256DecodeProgram.stores, run, execute, WordRegisterMachine.read, put, words4]

theorem selector_exact (state : State) (within : bounded (words4 state 8 9 4 5)) :
    words4 (run radix P256DecodeProgram.select state) 8 9 4 5 =
      P256MontgomeryFinish.select (words4 state 8 9 4 5) 0 := by
  have codeEq : P256DecodeProgram.select = WordRegisterZeroSelect.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.decodeSelect) := by rfl
  rw [codeEq]
  have selected := WordRegisterZeroSelect.renamed_select P256PublicRenamings.decodeSelect (by rfl) (by rfl) state
  change words4 (run radix (WordRegisterZeroSelect.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.decodeSelect)) state) 8 9 4 5 =
    WordRegisterZeroSelect.choose (words4 state 8 9 4 5) at selected
  exact selected.trans (WordRegisterZeroSelect.choose_eq (words4 state 8 9 4 5) within)

theorem source_eq_manual (state : State) (within : bounded (words4 state 15 16 17 18)) :
    words4 (run radix P256DecodeProgram.program state) 23 24 25 26 =
      P256MontgomeryDecode.decode (words4 state 15 16 17 18) := by
  let loaded := run radix P256DecodeProgram.loads state
  let reduced := run radix P256DecodeReduction.code loaded
  have loads := loads_exact state
  have lowBound : bounded (words4 loaded 4 5 6 7) := (congrArg bounded loads.1).mpr within
  have law := P256DecodeReduction.source_contract loaded lowBound loads.2
  have selected := selector_exact reduced law.1
  rw [law.2.1, loads.1] at selected
  rw [program_partition, run_append, run_append, run_append, stores_exact]
  exact selected

def initial (input : Words) : State :=
  { registers := fun index =>
      if index = 15 then input.w0 else if index = 16 then input.w1 else
      if index = 17 then input.w2 else if index = 18 then input.w3 else 0,
    carry := 0 }

def decode (input : Words) : Words := words4 (run radix P256DecodeProgram.program (initial input)) 23 24 25 26

theorem initial_input (input : Words) : words4 (initial input) 15 16 17 18 = input := rfl

theorem decode_eq_manual (input : Words) (within : bounded input) : decode input = P256MontgomeryDecode.decode input :=
  source_eq_manual (initial input) within

theorem decode_contract (input : Words) (within : bounded input) :
    bounded (decode input) ∧ pack (decode input) = WordMontgomeryReduction.select (radix ^ 4) P256MontgomeryFold.prime
      (WordMontgomeryReduction.run radix P256MontgomeryFold.prime 4 (pack input)) := by
  rw [decode_eq_manual input within]
  exact P256MontgomeryDecode.decode_contract input within

theorem decode_canonical (input : Words) (within : bounded input) : pack (decode input) < P256MontgomeryFold.prime := by
  rw [decode_eq_manual input within]
  exact P256MontgomeryDecode.decode_canonical input within

theorem decode_residue (input : Words) (within : bounded input) :
    radix ^ 4 * pack (decode input) ≡ pack input [MOD P256MontgomeryFold.prime] := by
  rw [decode_eq_manual input within]
  exact P256MontgomeryDecode.decode_modEq input within

set_option maxRecDepth 4096 in
theorem operands_checked : WordRegisterBounds.codeCheck radix P256DecodeProgram.program = true := by rfl

theorem initial_bound (input : Words) (within : bounded input) : WordRegisterBounds.Bounded radix (initial input) := by
  refine ⟨?_, by change (0 : Nat) ≤ 1; decide⟩
  intro index
  dsimp only [initial]
  split_ifs <;> first
    | exact within.1
    | exact within.2.1
    | exact within.2.2.1
    | exact within.2.2.2
    | exact (by decide : 0 < radix)

theorem every_prefix (state : State) (within : WordRegisterBounds.Bounded radix state) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256DecodeProgram.program.take count) state) :=
  WordRegisterBounds.prefix_bound radix state P256DecodeProgram.program count (by decide) within operands_checked

theorem decode_prefix (input : Words) (within : bounded input) (count : Nat) :
    WordRegisterBounds.Bounded radix (run radix (P256DecodeProgram.program.take count) (initial input)) :=
  every_prefix (initial input) (initial_bound input within) count

end Cryptopals.P256DecodeCorrect
