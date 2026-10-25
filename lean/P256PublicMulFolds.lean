import P256PublicMulProgram
import P256PublicRenamings
import WordRegisterWideContract

set_option autoImplicit false

/-! All four literal public multiplication folds, including each cleared
old low register and the final five-word output consumed by the selector. -/
namespace Cryptopals.P256PublicMulFolds

open WordRegisterMachine WordRegisterViews WordRegisterFiveViews WordFiveAddition WordSquareCrosses P256CarryLimb

theorem fold0_contract (state : State) (within : Bounded6 (words6 state 4 5 6 7 8 9))
    (columnBound : pack6 (words6 state 4 5 6 7 8 9) < radix * radix ^ 4 + P256MontgomeryFold.prime) :
    let next := run radix P256PublicMulProgram.fold0 state
    Bounded6 (words6 next 5 6 7 8 9 4) ∧ pack6 (words6 next 5 6 7 8 9 4) =
      WordMontgomeryReduction.step radix P256MontgomeryFold.prime (pack6 (words6 state 4 5 6 7 8 9)) ∧
      next.registers 4 = 0 ∧ pack6 (words6 next 5 6 7 8 9 4) < radix ^ 4 + P256MontgomeryFold.prime ∧ next.carry = 0 := by
  have partition : P256PublicMulProgram.fold0 = WordRegisterWideFold.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.wideFold0) ++ [.clear 4] := by rfl
  dsimp only
  rw [partition]
  exact WordRegisterWideContract.cleared_contract P256PublicRenamings.wideFold0 (by rfl) (by rfl) state within columnBound

theorem fold1_contract (state : State) (within : Bounded6 (words6 state 5 6 7 8 9 4))
    (columnBound : pack6 (words6 state 5 6 7 8 9 4) < radix * radix ^ 4 + P256MontgomeryFold.prime) :
    let next := run radix P256PublicMulProgram.fold1 state
    Bounded6 (words6 next 6 7 8 9 4 5) ∧ pack6 (words6 next 6 7 8 9 4 5) =
      WordMontgomeryReduction.step radix P256MontgomeryFold.prime (pack6 (words6 state 5 6 7 8 9 4)) ∧
      next.registers 5 = 0 ∧ pack6 (words6 next 6 7 8 9 4 5) < radix ^ 4 + P256MontgomeryFold.prime ∧ next.carry = 0 := by
  have partition : P256PublicMulProgram.fold1 = WordRegisterWideFold.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.wideFold1) ++ [.clear 5] := by rfl
  dsimp only
  rw [partition]
  exact WordRegisterWideContract.cleared_contract P256PublicRenamings.wideFold1 (by rfl) (by rfl) state within columnBound

theorem fold2_contract (state : State) (within : Bounded6 (words6 state 6 7 8 9 4 5))
    (columnBound : pack6 (words6 state 6 7 8 9 4 5) < radix * radix ^ 4 + P256MontgomeryFold.prime) :
    let next := run radix P256PublicMulProgram.fold2 state
    Bounded6 (words6 next 7 8 9 4 5 6) ∧ pack6 (words6 next 7 8 9 4 5 6) =
      WordMontgomeryReduction.step radix P256MontgomeryFold.prime (pack6 (words6 state 6 7 8 9 4 5)) ∧
      next.registers 6 = 0 ∧ pack6 (words6 next 7 8 9 4 5 6) < radix ^ 4 + P256MontgomeryFold.prime ∧ next.carry = 0 := by
  have partition : P256PublicMulProgram.fold2 = WordRegisterWideFold.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.wideFold2) ++ [.clear 6] := by rfl
  dsimp only
  rw [partition]
  exact WordRegisterWideContract.cleared_contract P256PublicRenamings.wideFold2 (by rfl) (by rfl) state within columnBound

theorem fold3_contract (state : State) (within : Bounded6 (words6 state 7 8 9 4 5 6))
    (columnBound : pack6 (words6 state 7 8 9 4 5 6) < radix * radix ^ 4 + P256MontgomeryFold.prime) :
    let next := run radix P256PublicMulProgram.fold3 state
    Bounded5 (words5 next 8 9 4 5 6) ∧ next.carry = 0 ∧ pack5 (words5 next 8 9 4 5 6) =
      WordMontgomeryReduction.step radix P256MontgomeryFold.prime (pack6 (words6 state 7 8 9 4 5 6)) ∧
      pack5 (words5 next 8 9 4 5 6) < radix ^ 4 + P256MontgomeryFold.prime := by
  have partition : P256PublicMulProgram.fold3 = WordRegisterWideFold.code.map
    (WordRegisterRenaming.instruction P256PublicRenamings.wideFold3) := by rfl
  dsimp only
  rw [partition]
  exact WordRegisterWideContract.source_contract P256PublicRenamings.wideFold3 (by rfl) (by rfl) state within columnBound

end Cryptopals.P256PublicMulFolds
