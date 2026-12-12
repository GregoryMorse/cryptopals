import Solution3_17
import Solution4_29
import Solution8_60
import ModularSignReflections

set_option autoImplicit false
set_option Elab.async false

/-! Exact mathematical qualifiers for the errata. The four results concern
    a suffix predicate, word lengths, modular inverses and reflection orbits.
    Edition attribution and concrete runtime behavior are separate questions. -/
namespace Cryptopals.ErrataDomainChecks

/-- An accepted block can have a final length other than one. -/
theorem valid_suffix_not_singleton :
    ∃ block : PaddingOracle.Block, PaddingOracle.validSuffix block ∧
      block[15].toNat = 2 ∧ block[15].toNat ≠ 1 := by
  refine ⟨Vector.replicate 16 (2 : FixedXor.Byte), ?_, by decide, by decide⟩
  unfold PaddingOracle.validSuffix
  exact ⟨by decide, by decide, fun i _ => by simp⟩

/-- The extra word cannot equal the original, even for an empty suffix.
    This supplies the strict length fact separate from continuation. -/
theorem padded_word_strict (word suffix : List FixedXor.Byte) (offset : Nat) :
    word.length <
      (word ++ MerkleDamgard.glue true (offset + word.length) ++ suffix).length := by
  rw [List.length_append, List.length_append, MerkleDamgard.glue_length]
  omega

theorem inverse_iff_coprime (a n : Nat) :
    (∃ x : ZMod n, (a : ZMod n) * x = 1) ↔ Nat.Coprime a n := by
  rw [← isUnit_iff_exists_inv, ZMod.isUnit_iff_coprime]

theorem prime_factor_has_no_inverse (p q : Nat) (prime : Nat.Prime p) :
    ¬ ∃ x : ZMod (p * q), (p : ZMod (p * q)) * x = 1 := by
  rw [← isUnit_iff_exists_inv, ZMod.isUnit_prime_iff_not_dvd prime]
  exact fun excludes => excludes (dvd_mul_right p q)

/-- Match the challenge's natural-residue convention, including residue zero,
    to the additive reflection theorem. The bound prevents truncated subtraction. -/
theorem residue_reflection (period shift value : Nat) (positive : 0 < period)
    (within : value ≤ shift) :
    MontgomeryTwist.sameSignClassMod period value (shift - value) ↔
      ModularSignReflections.PreservesSignClass period shift value := by
  unfold MontgomeryTwist.sameSignClassMod ModularSignReflections.PreservesSignClass
  change Nat.ModEq period value (shift - value) ∨
    Nat.ModEq period value (period - (shift - value) % period) ↔ _
  rw [← ZMod.natCast_eq_natCast_iff, ← ZMod.natCast_eq_natCast_iff,
    Nat.cast_sub (Nat.mod_lt (shift - value) positive).le, ZMod.natCast_self,
    ZMod.natCast_mod, Nat.cast_sub within, zero_sub]
  refine or_congr eq_comm ⟨?_, ?_⟩
  · intro h
    simpa only [neg_neg] using congrArg Neg.neg h.symm
  · intro h
    simpa only [neg_neg] using congrArg Neg.neg h.symm

theorem same_sign_other_period_iff (period shift value : Nat) (positive : 0 < period)
    (within : value ≤ shift) :
    MontgomeryTwist.sameSignClassMod period value (shift - value) ↔
      period ∣ shift ∨ 2 * value ≡ shift [MOD period] :=
  (residue_reflection period shift value positive within).trans
    (ModularSignReflections.preserves_sign_iff period shift value)

theorem own_period_preserves_sign (n d : Nat) (positive : 0 < n) (within : d ≤ n) :
    MontgomeryTwist.sameSignClassMod n d (n - d) :=
  (same_sign_other_period_iff n n d positive within).mpr (Or.inl (dvd_refl _))

/-- Different periods alone do not decide whether a particular orbit is fixed. -/
theorem different_periods_both_cases :
    MontgomeryTwist.sameSignClassMod 5 1 (7 - 1) ∧
    ¬ MontgomeryTwist.sameSignClassMod 5 2 (7 - 2) := by
  unfold MontgomeryTwist.sameSignClassMod
  decide

end Cryptopals.ErrataDomainChecks
