import WordRawSelector
import P256MontgomeryFinish
import P256InlineDouble

set_option autoImplicit false

/-! Exact addition on every bounded raw integer, including the final
2^256 wrap. Canonical output and correct field residue are separate
properties; the upper raw-sum interval is canonical but changes residue. -/
namespace Cryptopals.P256RawAddition

open P256CarryFault

def addValue (left right : Nat) : Nat := WordMontgomeryReduction.select limbModulus prime (left + right)

theorem value_bounded (left right : Nat) : addValue left right < limbModulus := by
  unfold addValue WordMontgomeryReduction.select
  split <;> exact Nat.mod_lt _ (by decide)

theorem value_unwrapped (left right : Nat) :
    addValue left right = if left + right < prime then left + right else (left + right - prime) % limbModulus := by
  unfold addValue WordMontgomeryReduction.select
  by_cases less : left + right < prime
  · simp only [less, ite_true, show ¬ prime ≤ left + right by omega, ite_false,
      Nat.mod_eq_of_lt (lt_trans less prime_lt_limb)]
  · simp only [less, ite_false, show prime ≤ left + right by omega, ite_true]

theorem below_prime (left right : Nat) (below : left + right < prime) : addValue left right = left + right := by
  rw [value_unwrapped, ite_eq_left below]

theorem below_wrap (left right : Nat) (below : left + right < limbModulus + prime) :
    addValue left right = if prime ≤ left + right then left + right - prime else left + right :=
  WordMontgomeryReduction.selected_value limbModulus prime (left + right) prime_lt_limb below

theorem above_wrap (left right : Nat) (within : left + right < 2 * limbModulus) (wrapped : limbModulus + prime ≤ left + right) :
    addValue left right = left + right - prime - limbModulus := by
  rw [value_unwrapped, ite_eq_right (by omega)]
  rw [Nat.mod_eq_sub_mod (by omega : limbModulus ≤ left + right - prime), Nat.mod_eq_of_lt (by omega)]

theorem canonical_inputs (left right : Nat) (leftBound : left < prime) (rightBound : right < prime) :
    addValue left right = (left + right) % prime := by
  have limit : left + right < limbModulus + prime := by have h := prime_lt_limb; omega
  have canonical := (WordMontgomeryReduction.selected_canonical_iff limbModulus prime (left + right) prime_lt_limb limit).2 (by omega)
  change addValue left right < prime at canonical
  have residue := WordMontgomeryReduction.selected_modEq limbModulus prime (left + right) prime_lt_limb limit
  change addValue left right % prime = (left + right) % prime at residue
  rw [Nat.mod_eq_of_lt canonical] at residue
  exact residue

theorem no_wrap_residue (left right : Nat) (below : left + right < limbModulus + prime) :
    addValue left right % prime = (left + right) % prime :=
  WordMontgomeryReduction.selected_modEq limbModulus prime (left + right) prime_lt_limb below

theorem wrapped_interval (left right : Nat) (within : left + right < 2 * limbModulus)
    (wrapped : limbModulus + prime ≤ left + right) :
    addValue left right < gap ∧ addValue left right + gap = (left + right) % prime := by
  have relation := prime_add_gap
  have gapSmall : 2 * gap < prime := by decide
  have positive := gap_pos
  have low : 2 * prime ≤ left + right := by omega
  have high : left + right - prime - prime < prime := by omega
  have residue : (left + right) % prime = left + right - prime - prime := by
    rw [Nat.mod_eq_sub_mod (by omega : prime ≤ left + right), Nat.mod_eq_sub_mod (by omega : prime ≤ left + right - prime),
      Nat.mod_eq_of_lt high]
  rw [above_wrap left right within wrapped, residue]
  omega

theorem wrapped_wrong_residue (left right : Nat) (within : left + right < 2 * limbModulus)
    (wrapped : limbModulus + prime ≤ left + right) :
    addValue left right < prime ∧ addValue left right % prime ≠ (left + right) % prime := by
  have law := wrapped_interval left right within wrapped
  have canonical := lt_trans law.1 gap_lt_prime
  rw [Nat.mod_eq_of_lt canonical]
  exact ⟨canonical, by have h := gap_pos; omega⟩

theorem residue_iff (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    addValue left right % prime = (left + right) % prime ↔ left + right < limbModulus + prime := by
  constructor
  · intro same
    by_contra wrapped
    exact (wrapped_wrong_residue left right (by omega) (by omega)).2 same
  · exact no_wrap_residue left right

theorem double_eq (value : Nat) : addValue value value = P256InlineDouble.inlineDouble value := by
  rw [value_unwrapped]
  simp only [P256InlineDouble.inlineDouble, two_mul]

theorem limb_modulus : P256CarryLimb.radix ^ 4 = limbModulus := by decide

theorem select_raw (words : P256CarryLimb.Words) (within : P256CarryLimb.bounded words) (top : Nat) :
    P256CarryLimb.pack (P256MontgomeryFinish.select words top) = WordMontgomeryReduction.select limbModulus prime
      (P256CarryLimb.pack words + limbModulus * top) := by
  rw [P256MontgomeryFinish.select_pack words within top,
    WordRawSelector.selected_value (P256CarryLimb.radix ^ 4) P256MontgomeryFold.prime (P256CarryLimb.pack words) top
      P256MontgomeryFold.parameter_bounds.2.2.2 (P256CarryLimb.pack_lt_radix_four words within), limb_modulus]
  rfl

theorem finish_raw (left right : P256CarryLimb.Words) (leftBound : P256CarryLimb.bounded left) (rightBound : P256CarryLimb.bounded right) :
    P256CarryLimb.bounded (P256MontgomeryFinish.finish left right) ∧
      P256CarryLimb.pack (P256MontgomeryFinish.finish left right) = addValue (P256CarryLimb.pack left) (P256CarryLimb.pack right) := by
  have added := P256CarryLimb.addChain_correct right left rightBound leftBound
  have equation : P256CarryLimb.pack (P256CarryLimb.addChain right left).1 + limbModulus * (P256CarryLimb.addChain right left).2 =
      P256CarryLimb.pack left + P256CarryLimb.pack right := by
    rw [← limb_modulus]
    exact added.1.trans (Nat.add_comm _ _)
  exact ⟨P256MontgomeryFinish.select_bounded _ added.2.1 _,
    (select_raw _ added.2.1 _).trans (congrArg (WordMontgomeryReduction.select limbModulus prime) equation)⟩

end Cryptopals.P256RawAddition
