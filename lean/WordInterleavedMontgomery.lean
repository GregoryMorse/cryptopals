import WordMontgomeryHigh
import WordSchoolbookProduct

set_option autoImplicit false

/-! Add one product column and reduce one low word, repeatedly. The
computed interleaved recurrence equals full-product Montgomery reduction
in every width. All entered accumulators and complete column sums have
explicit bounds; no canonical operand or successful trace is assumed. -/
namespace Cryptopals.WordInterleavedMontgomery

def loop (radix prime left : Nat) : Nat → List Nat → Nat
  | accumulator, [] => accumulator
  | accumulator, digit :: remaining =>
      loop radix prime left (WordMontgomeryReduction.step radix prime (accumulator + left * digit)) remaining

theorem run_tail (radix prime count value : Nat) :
    WordMontgomeryReduction.run radix prime (count + 1) value =
      WordMontgomeryReduction.step radix prime (WordMontgomeryReduction.run radix prime count value) := by
  induction count generalizing value with
  | zero => rfl
  | succ count ih => simpa only [WordMontgomeryReduction.run] using ih (WordMontgomeryReduction.step radix prime value)

theorem insert_column (radix prime coefficient count value column : Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) :
    WordMontgomeryReduction.step radix prime (WordMontgomeryReduction.run radix prime count value + column) =
      WordMontgomeryReduction.run radix prime (count + 1) (value + radix ^ count * column) := by
  rw [run_tail, WordMontgomeryHigh.run_add_high radix prime coefficient count value column positive special]

theorem loop_eq_run (radix prime coefficient left accumulator : Nat) (digits : List Nat)
    (positive : 0 < radix) (special : prime + 1 = radix * coefficient) :
    loop radix prime left accumulator digits = WordMontgomeryReduction.run radix prime digits.length
      (accumulator + left * WordSchoolbookProduct.pack radix digits) := by
  induction digits generalizing accumulator with
  | nil => simp only [loop, WordSchoolbookProduct.pack, List.length_nil, WordMontgomeryReduction.run, mul_zero, Nat.add_zero]
  | cons digit remaining ih =>
      rw [loop, ih]
      have split : accumulator + left * WordSchoolbookProduct.pack radix (digit :: remaining) =
          accumulator + left * digit + radix * (left * WordSchoolbookProduct.pack radix remaining) := by
        simp only [WordSchoolbookProduct.pack]
        ring
      rw [List.length_cons, split, WordMontgomeryReduction.run,
        WordMontgomeryHigh.step_add_high radix prime coefficient _ _ positive special]

theorem column_bound (radix prime bound left accumulator digit : Nat) (positive : 0 < radix)
    (leftBound : left < bound) (accBound : accumulator < bound + prime) (digitBound : digit < radix) :
    accumulator + left * digit < radix * bound + prime := by
  have predecessor : radix - 1 + 1 = radix := by omega
  have product := Nat.mul_le_mul (Nat.le_of_lt leftBound) (show digit ≤ radix - 1 by omega)
  nlinarith

theorem fold_bound (radix prime bound value : Nat) (positive : 0 < radix)
    (within : value < radix * bound + prime) : WordMontgomeryReduction.step radix prime value < bound + prime := by
  have digit := Nat.mod_lt value positive
  have product := Nat.mul_le_mul_right prime (show value % radix ≤ radix - 1 by omega)
  have predecessor : radix - 1 + 1 = radix := by omega
  apply (Nat.div_lt_iff_lt_mul positive).2
  nlinarith

theorem loop_bound (radix prime bound left accumulator : Nat) (digits : List Nat) (positive : 0 < radix)
    (leftBound : left < bound) (accBound : accumulator < bound + prime) (digitBounds : WordSchoolbookProduct.Bounded radix digits) :
    loop radix prime left accumulator digits < bound + prime := by
  induction digits generalizing accumulator with
  | nil => exact accBound
  | cons digit remaining ih =>
      have digitBound := digitBounds digit (by simp)
      have column := column_bound radix prime bound left accumulator digit positive leftBound accBound digitBound
      exact ih _ (fold_bound radix prime bound _ positive column)
        (fun value member => digitBounds value (by simp [member]))

theorem zero_initial (radix prime coefficient left : Nat) (digits : List Nat) (positive : 0 < radix)
    (special : prime + 1 = radix * coefficient) :
    loop radix prime left 0 digits =
      WordMontgomeryReduction.run radix prime digits.length (left * WordSchoolbookProduct.pack radix digits) := by
  simpa only [Nat.zero_add] using loop_eq_run radix prime coefficient left 0 digits positive special

end Cryptopals.WordInterleavedMontgomery
