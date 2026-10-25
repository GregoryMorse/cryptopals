import P256CarryLimb

set_option autoImplicit false

/-! Exact 257-bit conditional halving used by the historical point double.
The high carry is retained; a noncanonical input is not silently reduced. -/
namespace Cryptopals.P256HalfWords

open P256CarryLimb P256CarryFault

def halfValue (input : Nat) : Nat :=
  if input % 2 = 0 then input / 2 else (input + prime) / 2

def pairShift (low high : Nat) : Nat := low / 2 + high % 2 * (radix / 2)

def shift (input : Words) (top : Nat) : Words :=
  ⟨pairShift input.w0 input.w1, pairShift input.w1 input.w2,
    pairShift input.w2 input.w3, pairShift input.w3 top⟩

def selected (input : Words) : Words × Nat :=
  if input.w0 % 2 = 0 then (input, 0) else addChain input primeWords

def half (input : Words) : Words := shift (selected input).1 (selected input).2

theorem radix_even : radix % 2 = 0 := by decide

theorem prime_odd : prime % 2 = 1 := by decide

theorem pair_identity (low high : Nat) :
    2 * pairShift low high + low % 2 = low + radix * (high % 2) := by
  have division := Nat.mod_add_div low 2
  have even : 2 * (radix / 2) = radix := by decide
  unfold pairShift
  linear_combination division + (high % 2) * even

theorem pair_bounded (low high : Nat) (within : low < radix) : pairShift low high < radix := by
  have division := Nat.mod_add_div low 2
  have bit := Nat.mod_lt high (by decide : 0 < 2)
  unfold pairShift radix at *
  omega

theorem shift_bounded (input : Words) (top : Nat) (within : bounded input) : bounded (shift input top) :=
  ⟨pair_bounded _ _ within.1, pair_bounded _ _ within.2.1,
    pair_bounded _ _ within.2.2.1, pair_bounded _ _ within.2.2.2⟩

theorem shift_identity (input : Words) (top : Nat) :
    2 * pack (shift input top) + input.w0 % 2 = pack input + radix ^ 4 * (top % 2) := by
  have h0 := pair_identity input.w0 input.w1
  have h1 := pair_identity input.w1 input.w2
  have h2 := pair_identity input.w2 input.w3
  have h3 := pair_identity input.w3 top
  unfold pack shift
  linear_combination h0 + radix * h1 + radix ^ 2 * h2 + radix ^ 3 * h3

theorem shift_numeric (input : Words) (top : Nat) (bit : top ≤ 1) :
    pack (shift input top) = (pack input + radix ^ 4 * top) / 2 := by
  have identity := shift_identity input top
  have remainder := Nat.mod_lt input.w0 (by decide : 0 < 2)
  rw [Nat.mod_eq_of_lt (by omega : top < 2)] at identity
  omega

theorem pack_parity (input : Words) : pack input % 2 = input.w0 % 2 := by
  unfold pack radix
  omega

theorem and_carry (top low : Nat) (bit : top ≤ 1) :
    top &&& low = if low % 2 = 0 then 0 else top := by
  rcases Nat.le_one_iff_eq_zero_or_eq_one.1 bit with zero | one
  · simp [zero]
  · rw [one, Nat.one_and_eq_mod_two]
    have remainder := Nat.mod_lt low (by decide : 0 < 2)
    split_ifs <;> omega

theorem selected_bounded (input : Words) (within : bounded input) :
    bounded (selected input).1 ∧ (selected input).2 ≤ 1 := by
  unfold selected
  split_ifs
  · exact ⟨within, by change (0 : Nat) ≤ 1; decide⟩
  · exact (addChain_correct input primeWords within primeWords_bounded).2

theorem selected_numeric (input : Words) (within : bounded input) :
    pack (selected input).1 + radix ^ 4 * (selected input).2 =
      if pack input % 2 = 0 then pack input else pack input + prime := by
  rw [pack_parity]
  unfold selected
  split_ifs
  · simp only [mul_zero, Nat.add_zero]
  · simpa only [primeWords_pack] using (addChain_correct input primeWords within primeWords_bounded).1

theorem half_contract (input : Words) (within : bounded input) :
    bounded (half input) ∧ pack (half input) = halfValue (pack input) := by
  have selectedBounds := selected_bounded input within
  have numeric := shift_numeric (selected input).1 (selected input).2 selectedBounds.2
  rw [selected_numeric input within] at numeric
  refine ⟨shift_bounded _ _ selectedBounds.1, ?_⟩
  change pack (shift (selected input).1 (selected input).2) = halfValue (pack input)
  rw [numeric]
  unfold halfValue
  split_ifs <;> rfl

theorem doubled_value (input : Nat) :
    2 * halfValue input = if input % 2 = 0 then input else input + prime := by
  have inputDivision := Nat.mod_add_div input 2
  have inputRemainder := Nat.mod_lt input (by decide : 0 < 2)
  have sumDivision := Nat.mod_add_div (input + prime) 2
  have sumParity : (input + prime) % 2 = (input % 2 + 1) % 2 := by
    rw [Nat.add_mod, prime_odd]
  unfold halfValue
  split_ifs with even
  · omega
  · have odd : input % 2 = 1 := by omega
    rw [odd] at sumParity
    norm_num at sumParity
    omega

theorem residue (input : Nat) : 2 * halfValue input % prime = input % prime := by
  rw [doubled_value]
  split_ifs <;> simp only [Nat.add_mod_right]

theorem value_bounded (input : Nat) (within : input < limbModulus) : halfValue input < limbModulus := by
  have law := doubled_value input
  have primeBound := prime_lt_limb
  split_ifs at law <;> omega

theorem canonical_output (input : Nat) (within : input < prime) : halfValue input < prime := by
  have law := doubled_value input
  split_ifs at law <;> omega

end Cryptopals.P256HalfWords
