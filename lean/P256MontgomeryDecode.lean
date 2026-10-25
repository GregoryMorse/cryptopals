import P256MontgomeryProduct

set_option autoImplicit false

/-! Four folds followed by the decoder's four-word subtraction. Its high
word is zero, so the lower borrow alone determines the conditional restore.
Unlike raw products, all bounded raw decoder inputs have canonical output. -/
namespace Cryptopals.P256MontgomeryDecode

open P256CarryLimb
open P256MontgomeryFold (prime)

def decode (words : Words) : Words := P256MontgomeryFinish.select (P256MontgomeryFold.loop 4 words) 0

theorem zero_selector_contract (words : Words) (within : bounded words) :
    bounded (P256MontgomeryFinish.select words 0) ∧
      pack (P256MontgomeryFinish.select words 0) = WordMontgomeryReduction.select (radix ^ 4) prime (pack words) := by
  have fits := pack_lt_radix_four words within
  have range : pack words + radix ^ 4 * 0 < radix ^ 4 + prime := by omega
  have selected := P256MontgomeryFinish.select_refines words within 0 range
  exact ⟨P256MontgomeryFinish.select_bounded words within 0,
    selected.trans (congrArg (WordMontgomeryReduction.select (radix ^ 4) prime)
      (by simp only [mul_zero, Nat.add_zero]))⟩

theorem decode_contract (words : Words) (within : bounded words) :
    bounded (decode words) ∧ pack (decode words) =
      WordMontgomeryReduction.select (radix ^ 4) prime (WordMontgomeryReduction.run radix prime 4 (pack words)) := by
  have folded := P256MontgomeryFold.four_folds words within
  have selected := zero_selector_contract (P256MontgomeryFold.loop 4 words) folded.1
  exact ⟨selected.1, selected.2.trans (congrArg (WordMontgomeryReduction.select (radix ^ 4) prime) folded.2)⟩

theorem bounded_input_canonical (bound prime value : Nat) (positive : 0 < prime) (within : value < bound) :
    value < prime * bound := by nlinarith

theorem decode_canonical (words : Words) (within : bounded words) : pack (decode words) < prime := by
  rw [(decode_contract words within).2]
  have productBound : pack words < radix ^ 4 * radix ^ 4 :=
    bounded_input_canonical (radix ^ 4) (radix ^ 4) (pack words) (by decide) (pack_lt_radix_four words within)
  exact (WordMontgomeryReduction.selected_canonical_iff _ _ _ P256MontgomeryFold.parameter_bounds.2.2.2
    (WordMontgomeryReduction.raw_run_bound radix prime P256MontgomeryFold.coefficient 4 _ (by decide)
      P256MontgomeryFold.parameter_identity productBound)).2
    (WordMontgomeryReduction.canonical_run_bound radix prime P256MontgomeryFold.coefficient 4 _ (by decide)
      P256MontgomeryFold.parameter_identity
      (bounded_input_canonical (radix ^ 4) prime (pack words) P256CarryFault.prime_pos (pack_lt_radix_four words within)))

theorem decode_modEq (words : Words) (within : bounded words) : radix ^ 4 * pack (decode words) ≡ pack words [MOD prime] := by
  rw [(decode_contract words within).2]
  have productBound : pack words < radix ^ 4 * radix ^ 4 :=
    bounded_input_canonical (radix ^ 4) (radix ^ 4) (pack words) (by decide) (pack_lt_radix_four words within)
  have selected := WordMontgomeryReduction.selected_modEq (radix ^ 4) prime
    (WordMontgomeryReduction.run radix prime 4 (pack words)) P256MontgomeryFold.parameter_bounds.2.2.2
    (WordMontgomeryReduction.raw_run_bound radix prime P256MontgomeryFold.coefficient 4 _ (by decide)
      P256MontgomeryFold.parameter_identity productBound)
  exact ((Nat.ModEq.refl (radix ^ 4)).mul selected).trans
    (WordMontgomeryReduction.run_modEq radix prime P256MontgomeryFold.coefficient 4 (pack words) (by decide)
      P256MontgomeryFold.parameter_identity)

end Cryptopals.P256MontgomeryDecode
