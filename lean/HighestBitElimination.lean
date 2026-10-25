import PackedMatrixSemantics

set_option autoImplicit false

/-! Highest-bit dictionary elimination uses a genuinely decreasing row,
not a successful-elimination certificate. All widths include zero. -/
namespace Cryptopals.HighestBitElimination

open Cryptopals.GCM64PackedSignatureSpan

theorem highest_below (row width : Nat) (nonzero : row ≠ 0)
    (bounded : row < 2 ^ width) : row.log2 < width :=
  (Nat.log2_lt nonzero).2 bounded

theorem highest_set (row : Nat) (nonzero : row ≠ 0) :
    row.testBit row.log2 = true := Nat.testBit_log2 nonzero

theorem above_highest_zero (row bit : Nat) (above : row.log2 < bit) :
    row.testBit bit = false := by
  apply Nat.testBit_lt_two_pow
  exact Nat.lt_log2_self.trans_le (Nat.pow_le_pow_right (by decide) above)

theorem same_highest_xor_bound (row other : Nat) (rowNZ : row ≠ 0)
    (otherNZ : other ≠ 0) (same : other.log2 = row.log2) :
    row ^^^ other < 2 ^ row.log2 := by
  apply Nat.lt_pow_two_of_testBit
  intro bit above
  rw [Nat.testBit_xor]
  by_cases equal : bit = row.log2
  · subst bit
    rw [highest_set row rowNZ, ← same, highest_set other otherNZ]
    rfl
  · have strict : row.log2 < bit := by omega
    rw [above_highest_zero row bit strict,
      above_highest_zero other bit (by omega)]
    rfl

theorem same_highest_xor_decreases (row other : Nat) (rowNZ : row ≠ 0)
    (otherNZ : other ≠ 0) (same : other.log2 = row.log2) :
    row ^^^ other < row :=
  (same_highest_xor_bound row other rowNZ otherNZ same).trans_le
    (Nat.log2_self_le rowNZ)

theorem same_highest_xor_highest_decreases (row other : Nat) (rowNZ : row ≠ 0)
    (otherNZ : other ≠ 0) (same : other.log2 = row.log2)
    (resultNZ : row ^^^ other ≠ 0) : (row ^^^ other).log2 < row.log2 :=
  (Nat.log2_lt resultNZ).2 (same_highest_xor_bound row other rowNZ otherNZ same)

/-- Manual repeated-division bit length, the meaning of positive Python
`bit_length`; this route uses no host library implementation. -/
def bitLength (row : Nat) : Nat :=
  if row = 0 then 0 else bitLength (row / 2) + 1
termination_by row
decreasing_by omega

theorem bit_length_eq (row : Nat) :
    bitLength row = if row = 0 then 0 else row.log2 + 1 := by
  induction row using Nat.strong_induction_on with
  | h row ih =>
      rw [bitLength]
      by_cases zero : row = 0
      · simp only [zero, ite_true]
      · rw [ite_eq_right zero, ite_eq_right zero]
        have smaller : row / 2 < row := by omega
        rw [ih _ smaller]
        conv_rhs => rw [Nat.log2_def]
        by_cases small : row < 2
        · have unit : row = 1 := by omega
          simp [unit]
        · have quotientNZ : row / 2 ≠ 0 := by omega
          simp only [quotientNZ, ite_false, show 2 ≤ row by omega, ite_true]

theorem python_highest_index (row : Nat) (nonzero : row ≠ 0) :
    bitLength row - 1 = row.log2 := by
  simp [bit_length_eq, nonzero]

/-- Leading-zero arithmetic for a bounded word, independently of the
machine's leading-zero instruction. -/
def leadingZeros (width row : Nat) : Nat := width - bitLength row

theorem word_highest_index (width row : Nat) (nonzero : row ≠ 0)
    (bounded : row < 2 ^ width) : width - 1 - leadingZeros width row = row.log2 := by
  have below := highest_below row width nonzero bounded
  simp only [leadingZeros, bit_length_eq, nonzero, ite_false]
  omega

theorem high_half_index (row : Nat) (highNZ : row / 2 ^ 64 ≠ 0) :
    row.log2 = 64 + (row / 2 ^ 64).log2 := by
  have rowNZ : row ≠ 0 := by intro zero; simp [zero] at highNZ
  apply (Nat.log2_eq_iff rowNZ).2
  have bounds := (Nat.log2_eq_iff highNZ).1 rfl
  constructor
  · rw [Nat.pow_add]
    have mul := (Nat.le_div_iff_mul_le (by positivity : 0 < 2 ^ 64)).1 bounds.1
    simpa only [Nat.mul_comm] using mul
  · have exponent : 64 + (row / 2 ^ 64).log2 + 1 =
        ((row / 2 ^ 64).log2 + 1) + 64 := by omega
    rw [exponent, Nat.pow_add]
    exact (Nat.div_lt_iff_lt_mul (by positivity)).1 bounds.2

theorem csharp_high_branch (row : Nat) (bounded : row < 2 ^ 128)
    (highNZ : row / 2 ^ 64 ≠ 0) :
    127 - leadingZeros 64 (row / 2 ^ 64) = row.log2 := by
  have highBound : row / 2 ^ 64 < 2 ^ 64 := by
    apply (Nat.div_lt_iff_lt_mul (by positivity)).2
    simpa only [← Nat.pow_add] using bounded
  have below := highest_below _ 64 highNZ highBound
  rw [high_half_index row highNZ]
  simp only [leadingZeros, bit_length_eq, highNZ, ite_false]
  omega

theorem csharp_low_branch (row : Nat) (rowNZ : row ≠ 0)
    (highZero : row / 2 ^ 64 = 0) :
    63 - leadingZeros 64 row = row.log2 := by
  have bounded : row < 2 ^ 64 := by
    rcases (Nat.div_eq_zero_iff).1 highZero with impossible | small
    · norm_num at impossible
    · exact small
  exact word_highest_index 64 row rowNZ bounded

end Cryptopals.HighestBitElimination
