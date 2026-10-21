import P256Assembly
import Mathlib.Tactic

set_option autoImplicit false

/-!
Arithmetic specification of Go 1.8.1's `p256MulBy2Inline` macro. The macro
doubles a 256-bit field limb, tentatively subtracts `p` once across the
257-bit carry register, and returns the low 256 bits of the selected value.
The model is intended for inputs below `2^256`; it does not assert that any
particular scalar-multiplication trace feeds a faulty subtraction into this
macro. That source-level reachability remains a separate obligation.
-/

namespace Cryptopals.P256InlineDouble

open P256CarryFault

def inlineDouble (a : Nat) : Nat :=
  if 2 * a < prime then 2 * a else (2 * a - prime) % limbModulus

/-- The source macro's low 256-bit register, tentative reduction, and final
borrow-dependent selector. -/
def sourceInlineDouble (a : Nat) : Nat :=
  let doubled := 2 * a
  let wrapped := doubled % limbModulus
  let tentative := (wrapped + limbModulus - prime) % limbModulus
  if doubled < prime then wrapped else tentative

theorem sourceInlineDouble_eq_inlineDouble (a : Nat) (ha : a < limbModulus) :
    sourceInlineDouble a = inlineDouble a := by
  have hp := prime_lt_limb
  have htwice : 2 * a < 2 * limbModulus := by omega
  by_cases hsmall : 2 * a < prime
  · simp [sourceInlineDouble, inlineDouble, hsmall,
      Nat.mod_eq_of_lt (show 2 * a < limbModulus by omega)]
  · by_cases hcarry : 2 * a < limbModulus
    · simp only [sourceInlineDouble, inlineDouble, hsmall, ite_false,
        Nat.mod_eq_of_lt hcarry]
      rw [show 2 * a + limbModulus - prime =
          limbModulus + (2 * a - prime) by omega,
        Nat.add_mod_left]
    · have hwrapped : (2 * a) % limbModulus = 2 * a - limbModulus := by
        rw [Nat.mod_eq_sub_mod (by omega : 2 * a ≥ limbModulus),
          Nat.mod_eq_of_lt (by omega : 2 * a - limbModulus < limbModulus)]
      simp only [sourceInlineDouble, inlineDouble, hsmall, ite_false, hwrapped]
      rw [show 2 * a - limbModulus + limbModulus - prime =
          2 * a - prime by omega]

/-- A canonical input is doubled correctly modulo the P-256 prime. -/
theorem inlineDouble_canonical (a : Nat) (ha : a < prime) :
    inlineDouble a = (2 * a) % prime := by
  unfold inlineDouble
  split_ifs with hsmall
  · rw [Nat.mod_eq_of_lt hsmall]
  · have hbound : 2 * a - prime < limbModulus := by
      have hp := prime_lt_limb
      omega
    rw [Nat.mod_eq_of_lt hbound]
    rw [Nat.mod_eq_sub_mod (by omega : 2 * a ≥ prime),
      Nat.mod_eq_of_lt (by omega : 2 * a - prime < prime)]

/-- In the lower half of the faulty interval, a single macro reduction still
preserves the field residue, although the output remains noncanonical. -/
theorem inlineDouble_noncanonical_low (d : Nat) (_hd : d < gap)
    (hlow : 2 * d < gap) :
    inlineDouble (prime + d) = prime + 2 * d := by
  have hp := prime_add_gap
  have hbound : prime + 2 * d < limbModulus := by omega
  have heq : 2 * (prime + d) - prime = prime + 2 * d := by omega
  have hnot : ¬ 2 * (prime + d) < prime := by omega
  simp only [inlineDouble, hnot, ite_false]
  rw [heq, Nat.mod_eq_of_lt hbound]

/-- In the upper half, the source macro loses the extra `2^256` carry. -/
theorem inlineDouble_noncanonical_high (d : Nat) (hd : d < gap)
    (hhigh : gap ≤ 2 * d) :
    inlineDouble (prime + d) = 2 * d - gap := by
  have hp := prime_add_gap
  have hgp := gap_lt_prime
  have hpos := gap_pos
  have hbound : 2 * d - gap < limbModulus := by omega
  have heq : 2 * (prime + d) - prime = limbModulus + (2 * d - gap) := by omega
  have hnot : ¬ 2 * (prime + d) < prime := by omega
  simp only [inlineDouble, hnot, ite_false]
  rw [heq, Nat.add_mod_left, Nat.mod_eq_of_lt hbound]

/-- The upper-half result is not even congruent to the correct doubling. -/
theorem inlineDouble_noncanonical_wrong (d : Nat) (hd : d < gap)
    (hhigh : gap ≤ 2 * d) :
    inlineDouble (prime + d) % prime ≠ (2 * d) % prime := by
  rw [inlineDouble_noncanonical_high d hd hhigh]
  have hgp := gap_lt_prime
  have htwo : 2 * gap < prime := by decide
  have hpos := gap_pos
  have hsmall : 2 * d < prime := by omega
  rw [Nat.mod_eq_of_lt (show 2 * d - gap < prime by omega),
    Nat.mod_eq_of_lt hsmall]
  omega

/-- Compose the proved faulty subtraction with the source doubling macro.
When the subtraction's true difference is in the upper half of the fault
interval, the next macro doubles to a different field element. -/
theorem triggered_inlineDouble_wrong (a b : Nat)
    (trigger : carryTrigger a b) (hhigh : gap ≤ 2 * reducedSub a b) :
    inlineDouble (buggySub a b) % prime ≠
      (2 * reducedSub a b) % prime := by
  obtain ⟨hle, hgap⟩ := trigger
  have hd : reducedSub a b < gap := by
    simpa [reducedSub, hle] using hgap
  rw [triggered_output_is_prime_offset a b ⟨hle, hgap⟩]
  rw [Nat.add_comm]
  exact inlineDouble_noncanonical_wrong (reducedSub a b) hd hhigh

theorem assembly_sub_then_inlineDouble_wrong (a b : Nat)
    (ha : a < prime) (hb : b < prime)
    (trigger : carryTrigger a b) (hhigh : gap ≤ 2 * reducedSub a b) :
    inlineDouble (assemblySub a b) % prime ≠
      (2 * reducedSub a b) % prime := by
  rw [assembly_sub_eq_buggy a b ha hb]
  exact triggered_inlineDouble_wrong a b trigger hhigh

theorem assembly_sub_then_sourceInlineDouble_wrong (a b : Nat)
    (ha : a < prime) (hb : b < prime)
    (trigger : carryTrigger a b) (hhigh : gap ≤ 2 * reducedSub a b) :
    sourceInlineDouble (assemblySub a b) % prime ≠
      (2 * reducedSub a b) % prime := by
  have hfit : assemblySub a b < limbModulus := by
    rw [assembly_sub_eq_buggy a b ha hb]
    exact buggy_sub_fits_limb a b ha hb
  rw [sourceInlineDouble_eq_inlineDouble _ hfit]
  exact assembly_sub_then_inlineDouble_wrong a b ha hb trigger hhigh

end Cryptopals.P256InlineDouble
