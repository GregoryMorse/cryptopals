import P256PublicMulProgram
import P256PublicRenamings
import WordRegisterSelectReuse
import WordRegisterFiveViews

set_option autoImplicit false

/-! The public interleaved multiplier selects directly from its five-word
result. No extra high-half addition or canonical-input premise is needed. -/
namespace Cryptopals.P256PublicMulSelector

open WordRegisterMachine WordRegisterViews WordRegisterFiveViews WordFiveAddition P256CarryLimb

theorem source_exact (state : State) :
    words4 (run radix P256PublicMulProgram.select state) 8 9 4 5 =
      P256MontgomeryFinish.select (words4 state 8 9 4 5) (state.registers 6) := by
  have partition : P256PublicMulProgram.select = P256InternalMulTail.selectCode.map
    (WordRegisterRenaming.instruction P256PublicRenamings.mulSelect) := by rfl
  rw [partition]
  exact WordRegisterSelectReuse.renamed_select P256PublicRenamings.mulSelect (by rfl) (by rfl) state

theorem source_contract (state : State) (within : Bounded5 (words5 state 8 9 4 5 6))
    (range : pack5 (words5 state 8 9 4 5 6) < radix ^ 4 + P256MontgomeryFold.prime) :
    bounded (words4 (run radix P256PublicMulProgram.select state) 8 9 4 5) ∧
      pack (words4 (run radix P256PublicMulProgram.select state) 8 9 4 5) =
        WordMontgomeryReduction.select (radix ^ 4) P256MontgomeryFold.prime (pack5 (words5 state 8 9 4 5 6)) := by
  have lowBound : bounded (words4 state 8 9 4 5) := ⟨within.1, within.2.1, within.2.2.1, within.2.2.2.1⟩
  have split : pack (words4 state 8 9 4 5) + radix ^ 4 * state.registers 6 = pack5 (words5 state 8 9 4 5 6) :=
    (low_split (words5 state 8 9 4 5 6)).symm
  have fits : pack (words4 state 8 9 4 5) + radix ^ 4 * state.registers 6 < radix ^ 4 + P256MontgomeryFold.prime := split ▸ range
  have mathematical := P256MontgomeryFinish.select_refines (words4 state 8 9 4 5) lowBound (state.registers 6) fits
  rw [source_exact]
  exact ⟨P256MontgomeryFinish.select_bounded _ lowBound _,
    mathematical.trans (congrArg (WordMontgomeryReduction.select (radix ^ 4) P256MontgomeryFold.prime) split)⟩

end Cryptopals.P256PublicMulSelector
