import WordFiveAddition
import WordSquareCrosses
import P256MontgomeryFold
import WordInterleavedMontgomery

set_option autoImplicit false

/-! A complete six-word input reduced into five words. The column bound
proves zero carry rather than assuming that an extra carry is absent. -/
namespace Cryptopals.P256WideMontgomeryFold

open P256CarryLimb WordSquareCrosses WordFiveAddition

def lower (input : Words6) : Words5 := ⟨input.w1, input.w2, input.w3, input.w4, input.w5⟩
def correction (digit : Nat) : Words5 :=
  let old := P256MontgomeryFold.correction digit
  ⟨old.w0, old.w1, old.w2, old.w3, 0⟩
def fold (input : Words6) : Words5 × Nat := add5 (lower input) (correction input.w0)
def extend (input : Words5) : Words6 := ⟨input.w0, input.w1, input.w2, input.w3, input.w4, 0⟩

theorem lower_bound (input : Words6) (within : Bounded6 input) : Bounded5 (lower input) :=
  ⟨within.2.1, within.2.2.1, within.2.2.2.1, within.2.2.2.2.1, within.2.2.2.2.2⟩

theorem correction_bound (digit : Nat) (within : digit < radix) : Bounded5 (correction digit) := by
  have old := P256MontgomeryFold.correction_bound digit within
  exact ⟨old.1, old.2.1, old.2.2.1, old.2.2.2, by change (0 : Nat) < radix; decide⟩

theorem correction_value (digit : Nat) : pack5 (correction digit) = digit * P256MontgomeryFold.coefficient := by
  change pack (P256MontgomeryFold.correction digit) + radix ^ 4 * 0 = _
  rw [mul_zero, Nat.add_zero]
  exact P256MontgomeryFold.correction_pack digit

theorem input_split (input : Words6) : pack6 input = input.w0 + radix * pack5 (lower input) := by
  unfold pack6 pack5 lower
  ring

theorem input_low (input : Words6) (within : input.w0 < radix) : pack6 input % radix = input.w0 := by
  rw [input_split, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt within]

theorem input_high (input : Words6) (within : input.w0 < radix) : pack6 input / radix = pack5 (lower input) := by
  rw [input_split, Nat.add_mul_div_left _ _ (by decide : 0 < radix), Nat.div_eq_of_lt within, Nat.zero_add]

theorem fold_equation (input : Words6) (within : Bounded6 input) :
    pack5 (fold input).1 + radix ^ 5 * (fold input).2 = WordMontgomeryReduction.step radix P256MontgomeryFold.prime (pack6 input) := by
  have added := add5_contract (lower input) (correction input.w0) (lower_bound input within) (correction_bound input.w0 within.1)
  rw [WordMontgomeryReduction.step_fold radix P256MontgomeryFold.prime P256MontgomeryFold.coefficient _
    (by decide) P256MontgomeryFold.parameter_identity, input_low input within.1, input_high input within.1]
  exact added.2.2.trans (congrArg (fun value => pack5 (lower input) + value) (correction_value input.w0))

theorem fold_contract (input : Words6) (within : Bounded6 input)
    (columnBound : pack6 input < radix * radix ^ 4 + P256MontgomeryFold.prime) :
    Bounded5 (fold input).1 ∧ (fold input).2 = 0 ∧
      pack5 (fold input).1 = WordMontgomeryReduction.step radix P256MontgomeryFold.prime (pack6 input) ∧
      pack5 (fold input).1 < radix ^ 4 + P256MontgomeryFold.prime := by
  have added := add5_contract (lower input) (correction input.w0) (lower_bound input within) (correction_bound input.w0 within.1)
  have valueBound := WordInterleavedMontgomery.fold_bound radix P256MontgomeryFold.prime (radix ^ 4) (pack6 input) (by decide) columnBound
  have fits : WordMontgomeryReduction.step radix P256MontgomeryFold.prime (pack6 input) < radix ^ 5 :=
    lt_trans valueBound (by norm_num [radix, P256MontgomeryFold.prime, P256CarryFault.prime])
  have exact := P256MontgomeryFold.carry_zero (radix ^ 5) (pack5 (fold input).1) (fold input).2
    (WordMontgomeryReduction.step radix P256MontgomeryFold.prime (pack6 input)) (by decide) fits (fold_equation input within)
  have outputBound : pack5 (fold input).1 < radix ^ 4 + P256MontgomeryFold.prime :=
    (congrArg (fun value => value < radix ^ 4 + P256MontgomeryFold.prime) exact.2).mpr valueBound
  exact ⟨added.1, exact.1, exact.2, outputBound⟩

theorem extend_contract (input : Words5) (within : Bounded5 input) :
    Bounded6 (extend input) ∧ pack6 (extend input) = pack5 input ∧ (extend input).w5 = 0 := by
  exact ⟨⟨within.1, within.2.1, within.2.2.1, within.2.2.2.1, within.2.2.2.2, by change (0 : Nat) < radix; decide⟩,
    by simp only [extend, pack6, pack5, mul_zero, Nat.add_zero], rfl⟩

end Cryptopals.P256WideMontgomeryFold
