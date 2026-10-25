import P256SquareProducts
import P256InternalMulReduction

set_option autoImplicit false

/-! Both literal square reduction schedules. The public routine clears
its fifth carry register before the last fold; the fold preserves that
zero while computing a fresh zero carry for the following ADC chain. -/
namespace Cryptopals.P256SquareReductions

open WordRegisterMachine WordRegisterViews P256CarryLimb

def internalCode : List Instruction := P256InternalSquareProgram.fold0 ++ P256InternalSquareProgram.fold1 ++
  P256InternalSquareProgram.fold2 ++ P256InternalSquareProgram.fold3

def publicCode : List Instruction := P256PublicSquareProgram.fold0 ++ P256PublicSquareProgram.fold1 ++
  P256PublicSquareProgram.fold2 ++ P256PublicSquareProgram.clearCarry ++ P256PublicSquareProgram.fold3

theorem internal_code_same : internalCode = P256InternalMulReduction.code := by rfl

theorem internal_contract (state : State) (within : bounded (words4 state 2 3 4 5)) :
    let result := run radix internalCode state
    bounded (words4 result 2 3 4 5) ∧ words4 result 2 3 4 5 = P256MontgomeryFold.loop 4 (words4 state 2 3 4 5) ∧
      result.carry = 0 ∧ words4 result 10 11 12 13 = words4 state 10 11 12 13 := by
  have frame := four_frame radix state internalCode 10 11 12 13 (by
    simp [internalCode, P256InternalSquareProgram.fold0, P256InternalSquareProgram.fold1,
      P256InternalSquareProgram.fold2, P256InternalSquareProgram.fold3, WordRegisterFrame.writes])
  rw [internal_code_same] at frame
  dsimp only
  rw [internal_code_same]
  have law := P256InternalMulReduction.source_contract state within
  exact ⟨law.1, law.2.1, law.2.2.1, frame⟩

theorem renamed_fold (mapping : Equiv.Perm Nat) (low : mapping 0 = 0) (high : mapping 1 = 1)
    (code : List Instruction) (a b c d e f g h : Nat)
    (canonical : ∀ current : State,
      (words4 (run radix code current) e f g h, (run radix code current).carry) = P256MontgomeryFold.fold (words4 current a b c d) ∧
      words4 (run radix code current) 6 7 8 9 = words4 current 6 7 8 9) (state : State) :
    let next := run radix (code.map (WordRegisterRenaming.instruction mapping)) state
    (words4 next (mapping e) (mapping f) (mapping g) (mapping h), next.carry) =
      P256MontgomeryFold.fold (words4 state (mapping a) (mapping b) (mapping c) (mapping d)) ∧
      words4 next (mapping 6) (mapping 7) (mapping 8) (mapping 9) = words4 state (mapping 6) (mapping 7) (mapping 8) (mapping 9) := by
  have law := canonical (WordRegisterRenaming.project mapping state)
  have output := (pair_run_transfer radix mapping low high state code e f g h).trans law.1
  have input := four_rename mapping state a b c d
  have frame := (four_run_transfer radix mapping low high state code 6 7 8 9).trans law.2
  exact ⟨output.trans (congrArg P256MontgomeryFold.fold input), frame.trans (four_rename mapping state 6 7 8 9)⟩

theorem public_fold0 (state : State) :
    let next := run radix P256PublicSquareProgram.fold0 state
    (words4 next 5 6 7 4, next.carry) = P256MontgomeryFold.fold (words4 state 4 5 6 7) ∧
      words4 next 8 9 3 13 = words4 state 8 9 3 13 := by
  have codeEq : P256PublicSquareProgram.fold0 = P256InternalMulProgram.fold0.map
      (WordRegisterRenaming.instruction P256SquareRenamings.publicFold) := by rfl
  dsimp only
  rw [codeEq]
  exact renamed_fold P256SquareRenamings.publicFold (by rfl) (by rfl) P256InternalMulProgram.fold0
    2 3 4 5 3 4 5 2 (fun current => P256InternalMulFolds.fold0_exact current) state

theorem public_fold1 (state : State) :
    let next := run radix P256PublicSquareProgram.fold1 state
    (words4 next 6 7 4 5, next.carry) = P256MontgomeryFold.fold (words4 state 5 6 7 4) ∧
      words4 next 8 9 3 13 = words4 state 8 9 3 13 := by
  have codeEq : P256PublicSquareProgram.fold1 = P256InternalMulProgram.fold1.map
      (WordRegisterRenaming.instruction P256SquareRenamings.publicFold) := by rfl
  dsimp only
  rw [codeEq]
  exact renamed_fold P256SquareRenamings.publicFold (by rfl) (by rfl) P256InternalMulProgram.fold1
    3 4 5 2 4 5 2 3 (fun current => P256InternalMulFolds.fold1_exact current) state

theorem public_fold2 (state : State) :
    let next := run radix P256PublicSquareProgram.fold2 state
    (words4 next 7 4 5 6, next.carry) = P256MontgomeryFold.fold (words4 state 6 7 4 5) ∧
      words4 next 8 9 3 13 = words4 state 8 9 3 13 := by
  have codeEq : P256PublicSquareProgram.fold2 = P256InternalMulProgram.fold2.map
      (WordRegisterRenaming.instruction P256SquareRenamings.publicFold) := by rfl
  dsimp only
  rw [codeEq]
  exact renamed_fold P256SquareRenamings.publicFold (by rfl) (by rfl) P256InternalMulProgram.fold2
    4 5 2 3 5 2 3 4 (fun current => P256InternalMulFolds.fold2_exact current) state

theorem public_fold3 (state : State) :
    let next := run radix P256PublicSquareProgram.fold3 state
    (words4 next 4 5 6 7, next.carry) = P256MontgomeryFold.fold (words4 state 7 4 5 6) ∧
      words4 next 8 9 3 13 = words4 state 8 9 3 13 := by
  have codeEq : P256PublicSquareProgram.fold3 = P256InternalMulProgram.fold3.map
      (WordRegisterRenaming.instruction P256SquareRenamings.publicFold) := by rfl
  dsimp only
  rw [codeEq]
  exact renamed_fold P256SquareRenamings.publicFold (by rfl) (by rfl) P256InternalMulProgram.fold3
    5 2 3 4 2 3 4 5 (fun current => P256InternalMulFolds.fold3_exact current) state

theorem public_clear (state : State) :
    let cleared := run radix P256PublicSquareProgram.clearCarry state
    words4 cleared 7 4 5 6 = words4 state 7 4 5 6 ∧
      words4 cleared 8 9 3 13 = words4 state 8 9 3 13 ∧ cleared.registers 10 = 0 := by
  exact ⟨rfl, rfl, rfl⟩

theorem public_contract (state : State) (within : bounded (words4 state 4 5 6 7)) :
    let result := run radix publicCode state
    bounded (words4 result 4 5 6 7) ∧ words4 result 4 5 6 7 = P256MontgomeryFold.loop 4 (words4 state 4 5 6 7) ∧
      result.carry = 0 ∧ words4 result 8 9 3 13 = words4 state 8 9 3 13 ∧ result.registers 10 = 0 := by
  let s1 := run radix P256PublicSquareProgram.fold0 state
  let s2 := run radix P256PublicSquareProgram.fold1 s1
  let s3 := run radix P256PublicSquareProgram.fold2 s2
  let cleared := run radix P256PublicSquareProgram.clearCarry s3
  let s4 := run radix P256PublicSquareProgram.fold3 cleared
  have h0 := public_fold0 state
  have h1 := public_fold1 s1
  have h2 := public_fold2 s2
  have h3 := public_fold3 cleared
  have clearLaw := public_clear s3
  rw [clearLaw.1, clearLaw.2.1] at h3
  have w0 := congrArg Prod.fst h0.1
  have w1 := congrArg Prod.fst h1.1
  have w2 := congrArg Prod.fst h2.1
  have w3 := congrArg Prod.fst h3.1
  have b1 : bounded (words4 s1 5 6 7 4) := (congrArg bounded w0).mpr (P256MontgomeryFold.fold_contract (words4 state 4 5 6 7) within).1
  have b2 : bounded (words4 s2 6 7 4 5) := (congrArg bounded w1).mpr (P256MontgomeryFold.fold_contract (words4 s1 5 6 7 4) b1).1
  have b3 : bounded (words4 s3 7 4 5 6) := (congrArg bounded w2).mpr (P256MontgomeryFold.fold_contract (words4 s2 6 7 4 5) b2).1
  have b4 : bounded (words4 s4 4 5 6 7) := (congrArg bounded w3).mpr (P256MontgomeryFold.fold_contract (words4 s3 7 4 5 6) b3).1
  have zero : s4.carry = 0 := (congrArg Prod.snd h3.1).trans (P256MontgomeryFold.fold_contract (words4 s3 7 4 5 6) b3).2.1
  have complete := P256InternalMulReduction.four_steps (fun input => (P256MontgomeryFold.fold input).1)
    (words4 state 4 5 6 7) (words4 s1 5 6 7 4) (words4 s2 6 7 4 5) (words4 s3 7 4 5 6) (words4 s4 4 5 6 7) w0 w1 w2 w3
  have high := h3.2.trans (h2.2.trans (h1.2.trans h0.2))
  have top : s4.registers 10 = 0 :=
    (WordRegisterFrame.run_preserves radix cleared P256PublicSquareProgram.fold3 10 (by
      simp [P256PublicSquareProgram.fold3, WordRegisterFrame.writes])).trans clearLaw.2.2
  dsimp only
  rw [publicCode, run_append, run_append, run_append, run_append]
  change bounded (words4 s4 4 5 6 7) ∧ words4 s4 4 5 6 7 = P256MontgomeryFold.loop 4 (words4 state 4 5 6 7) ∧
    s4.carry = 0 ∧ words4 s4 8 9 3 13 = words4 state 8 9 3 13 ∧ s4.registers 10 = 0
  exact ⟨b4, complete, zero, high, top⟩

end Cryptopals.P256SquareReductions
