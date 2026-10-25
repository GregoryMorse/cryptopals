import P256WindowArithmetic

set_option autoImplicit false

/-! The four actual little-endian source words, rather than an unbounded
integer substituted for the two machine shifts. -/
namespace Cryptopals.P256WindowWords

open P256CarryLimb P256WindowArithmetic

def wordAt (words : Words) : Nat → Nat
  | 0 => words.w0
  | 1 => words.w1
  | 2 => words.w2
  | 3 => words.w3
  | _ => 0

abbrev WordBound := bounded

theorem at_bound (words : Words) (within : WordBound words) (index : Nat) : wordAt words index < radix := by
  unfold wordAt
  split <;> first | exact within.1 | exact within.2.1 | exact within.2.2.1 | exact within.2.2.2 | decide

theorem packed_bound (words : Words) (within : WordBound words) : pack words < 2 ^ 256 := by
  rcases within with ⟨h0, h1, h2, h3⟩
  unfold pack radix at *
  omega

theorem at_quotient (words : Words) (within : WordBound words) (index : Nat) (indexBound : index < 4) :
    wordAt words index = pack words / 2 ^ (64 * index) % radix := by
  rcases within with ⟨h0, h1, h2, h3⟩
  interval_cases index <;> norm_num [wordAt, pack, radix] at * <;> omega

theorem quotient_mask (value offset width : Nat) (within : offset + 6 ≤ width) :
    (value % 2 ^ width / 2 ^ offset) % 64 = value / 2 ^ offset % 64 := by
  have factor : 2 ^ width = 2 ^ offset * 2 ^ (width - offset) := by
    rw [← pow_add, Nat.add_sub_of_le (by omega : offset ≤ width)]
  rw [factor, Nat.mod_mul_right_div_self]
  exact Nat.mod_mod_of_dvd _ (Nat.pow_dvd_pow 2 (by omega : 6 ≤ width - offset))

theorem pair_window (value index offset : Nat) (within : offset < 64) :
    cross (value / 2 ^ (64 * index) % radix)
      (value / 2 ^ (64 * (index + 1)) % radix) offset =
      value / 2 ^ (64 * index + offset) % 64 := by
  have next : value / 2 ^ (64 * (index + 1)) = value / 2 ^ (64 * index) / radix := by
    simp only [Nat.div_div_eq_div_mul, radix, ← pow_add]
    congr 1
  rw [next, cross_exact _ _ _ (by omega), ← Nat.mod_mul (a := radix) (b := radix)]
  rw [show radix * radix = 2 ^ 128 by decide, quotient_mask _ offset 128 (by omega)]
  rw [Nat.div_div_eq_div_mul, ← pow_add]

def window (words : Words) (position : Nat) : Nat :=
  if position < 192 then
    cross (wordAt words (position / 64)) (wordAt words (position / 64 + 1)) (position % 64)
  else mask6 (right (wordAt words (position / 64)) (position % 64))

theorem source_bounds (position : Nat) (within : position < 256) :
    position / 64 < 4 ∧ position % 64 < 64 ∧
      (position < 192 → position / 64 + 1 < 4) := by omega

theorem window_exact (words : Words) (within : WordBound words) (position : Nat) (positionBound : position < 256) :
    window words position = pack words / 2 ^ position % 64 := by
  obtain ⟨indexBound, offsetBound, nextBound⟩ := source_bounds position positionBound
  have positionSplit : 64 * (position / 64) + position % 64 = position := by omega
  unfold window
  split_ifs with low
  · rw [at_quotient words within _ indexBound, at_quotient words within _ (nextBound low)]
    rw [pair_window _ _ _ offsetBound, positionSplit]
  · have index : position / 64 = 3 := by omega
    have highBound : pack words / 2 ^ 192 < radix := by
      apply (Nat.div_lt_iff_lt_mul (by decide)).2
      have bound := packed_bound words within
      norm_num [radix] at bound ⊢
      exact bound
    rw [at_quotient words within _ indexBound, index]
    change mask6 (right (pack words / 2 ^ 192 % radix) (position % 64)) = _
    rw [Nat.mod_eq_of_lt highBound]
    simp only [mask6, right, Nat.div_div_eq_div_mul, ← pow_add]
    congr 3
    omega

theorem top_window (words : Words) (within : WordBound words) :
    window words 254 = P256Booth.sourceWindow (pack words) 50 := by
  rw [window_exact words within 254 (by decide), P256Booth.sourceWindow_top]

theorem source_window (words : Words) (within : WordBound words) (index : Nat) (indexBound : index ≤ 50) :
    window words (5 * index + 4) = P256Booth.sourceWindow (pack words) index :=
  window_exact words within _ (by omega)

theorem top_no_sign (words : Words) (within : WordBound words) : window words 254 < 4 := by
  rw [window_exact words within 254 (by decide)]
  have high : pack words / 2 ^ 254 < 4 := by
    apply (Nat.div_lt_iff_lt_mul (by decide)).2
    simpa using packed_bound words within
  rw [Nat.mod_eq_of_lt (by omega : pack words / 2 ^ 254 < 64)]
  exact high

theorem final_low (words : Words) (within : WordBound words) :
    mask6 (left words.w0 1) = (2 * pack words) % 64 := by
  rw [low_exact]
  have low := at_quotient words within 0 (by decide)
  norm_num only [wordAt, Nat.mul_zero, pow_zero, Nat.div_one] at low
  rw [low, Nat.mul_mod, Nat.mod_mod_of_dvd _ (by decide : 64 ∣ radix), ← Nat.mul_mod]

end Cryptopals.P256WindowWords
