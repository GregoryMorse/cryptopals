import GF128WordDivisionSteps63

set_option autoImplicit false

namespace Cryptopals.GF128WordDivisionCellWork63

open GF128WordPolynomial GF128WordDivision GF128WordDivisionSteps63

abbrev Word := GF128Bit.Word

/-- List cells inspected by the executable indexed XOR. -/
def xorAtVisits : List Word → Nat → Nat
  | [], _ => 0
  | _ :: _, 0 => 1
  | _ :: rest, index + 1 => 1 + xorAtVisits rest index

theorem xor_at_visits_le (value : List Word) (index : Nat) :
    xorAtVisits value index ≤ value.length := by
  induction value generalizing index with
  | nil => simp [xorAtVisits]
  | cons current rest ih =>
      cases index with
      | zero => simp [xorAtVisits]
      | succ index =>
          simp only [xorAtVisits, List.length_cons]
          have tail := ih index
          omega

/-- The row update performs one indexed XOR per divisor coefficient. -/
def xorRowVisits (accumulator : List Word) (offset : Nat)
    (factor : Word) : List Word → Nat
  | [] => 0
  | coefficient :: rest =>
      xorAtVisits accumulator offset +
        xorRowVisits
          (xorAt accumulator offset (GF128Bit.multiply factor coefficient))
          (offset + 1) factor rest

theorem xor_row_visits_le (accumulator : List Word) (offset : Nat)
    (factor : Word) (row : List Word) :
    xorRowVisits accumulator offset factor row ≤
      row.length * accumulator.length := by
  induction row generalizing accumulator offset with
  | nil => simp [xorRowVisits]
  | cons coefficient rest ih =>
      have first := xor_at_visits_le accumulator offset
      have tail := ih
        (xorAt accumulator offset (GF128Bit.multiply factor coefficient))
        (offset + 1)
      rw [length_xorAt] at tail
      simp only [xorRowVisits, List.length_cons]
      rw [Nat.succ_mul]
      omega

theorem division_step_remainder_length_le (remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    (divisionStep remainder divisor remainderNonempty divisorNonempty).length ≤
      remainder.length := by
  unfold divisionStep remainderStep
  exact (trim_words_length_le _).trans (le_of_eq (length_xorRow _ _ _ _))

/-- Charge every indexed XOR visit, every trim input cell, and the quotient
indexed XOR. Fixed-width word multiplication and inversion are separate. -/
def stepCellVisits (remainder divisor quotient : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) : Nat :=
  let offset := remainder.length - divisor.length
  let factor := GF128Bit.multiply (remainder.getLast remainderNonempty)
    (GF128Power.inverseWord (divisor.getLast divisorNonempty))
  xorRowVisits remainder offset factor divisor + remainder.length +
    xorAtVisits quotient offset

theorem step_cell_visits_le (remainder divisor quotient : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    stepCellVisits remainder divisor quotient remainderNonempty divisorNonempty ≤
      divisor.length * remainder.length + remainder.length + quotient.length := by
  change xorRowVisits remainder (remainder.length - divisor.length)
      (GF128Bit.multiply (remainder.getLast remainderNonempty)
        (GF128Power.inverseWord (divisor.getLast divisorNonempty))) divisor +
      remainder.length +
      xorAtVisits quotient (remainder.length - divisor.length) ≤ _
  have row := xor_row_visits_le remainder (remainder.length - divisor.length)
    (GF128Bit.multiply (remainder.getLast remainderNonempty)
      (GF128Power.inverseWord (divisor.getLast divisorNonempty))) divisor
  have indexed := xor_at_visits_le quotient (remainder.length - divisor.length)
  omega

/-- Instrument the same branch and remainder/quotient transitions as the
manual division loop, charging coefficient-list cells per executed step. -/
def loopCellVisits (fuel : Nat) (divisor : List Word)
    (divisorNonempty : divisor ≠ []) (remainder quotient : List Word) : Nat :=
  match fuel with
  | 0 => 0
  | fuel + 1 =>
      if enough : divisor.length ≤ remainder.length then
        have remainderNonempty : remainder ≠ [] := by
          intro empty
          have positive := List.length_pos_iff_ne_nil.mpr divisorNonempty
          simp only [empty, List.length_nil] at enough
          omega
        stepCellVisits remainder divisor quotient remainderNonempty divisorNonempty +
          loopCellVisits fuel divisor divisorNonempty
            (divisionStep remainder divisor remainderNonempty divisorNonempty)
            (divisionQuotientStep quotient remainder divisor
              remainderNonempty divisorNonempty)
      else 0

theorem loop_cell_visits_le (fuel : Nat) (divisor : List Word)
    (divisorNonempty : divisor ≠ []) (remainder quotient : List Word)
    (remainderCap quotientCap : Nat)
    (remainderBound : remainder.length ≤ remainderCap)
    (quotientBound : quotient.length ≤ quotientCap) :
    loopCellVisits fuel divisor divisorNonempty remainder quotient ≤
      fuel * (divisor.length * remainderCap + remainderCap + quotientCap) := by
  induction fuel generalizing remainder quotient with
  | zero => simp [loopCellVisits]
  | succ fuel ih =>
      by_cases enough : divisor.length ≤ remainder.length
      · have remainderNonempty : remainder ≠ [] := by
          intro empty
          have positive := List.length_pos_iff_ne_nil.mpr divisorNonempty
          simp only [empty, List.length_nil] at enough
          omega
        have step := step_cell_visits_le remainder divisor quotient
          remainderNonempty divisorNonempty
        have nextRemainder := division_step_remainder_length_le remainder divisor
          remainderNonempty divisorNonempty
        have nextQuotient := divisionQuotientStep_length quotient remainder
          divisor remainderNonempty divisorNonempty
        have tail := ih
          (divisionStep remainder divisor remainderNonempty divisorNonempty)
          (divisionQuotientStep quotient remainder divisor
            remainderNonempty divisorNonempty)
          (by omega) (by omega)
        simp only [loopCellVisits, enough, dite_true]
        rw [Nat.succ_mul]
        have rowCap := Nat.mul_le_mul_left divisor.length remainderBound
        omega
      · simp [loopCellVisits, enough]

theorem divide_words_cell_visits_le (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    loopCellVisits (trimWords dividend).length (trimWords divisor)
      divisorNonempty (trimWords dividend)
      (List.replicate (quotientSize (trimWords dividend) (trimWords divisor)) 0) ≤
      (trimWords dividend).length *
        ((trimWords divisor).length * (trimWords dividend).length +
          (trimWords dividend).length +
          quotientSize (trimWords dividend) (trimWords divisor)) := by
  simpa only [List.length_replicate] using
    loop_cell_visits_le (trimWords dividend).length (trimWords divisor)
      divisorNonempty (trimWords dividend)
      (List.replicate (quotientSize (trimWords dividend) (trimWords divisor)) 0)
      (trimWords dividend).length
      (quotientSize (trimWords dividend) (trimWords divisor))
      (Nat.le_refl _) (by simp)

theorem quotient_size_le (dividend divisor : List Word) :
    quotientSize dividend divisor ≤ dividend.length + 1 := by
  unfold quotientSize
  split <;> omega

/-- A raw-input bound for all coefficient-list cells traversed by one manual
word-polynomial division. Fixed-width field operations are excluded. -/
theorem divide_words_cell_visits_input_le (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    loopCellVisits (trimWords dividend).length (trimWords divisor)
      divisorNonempty (trimWords dividend)
      (List.replicate (quotientSize (trimWords dividend) (trimWords divisor)) 0) ≤
      dividend.length *
        (divisor.length * dividend.length + 2 * dividend.length + 1) := by
  have exact := divide_words_cell_visits_le dividend divisor divisorNonempty
  have dividendBound := trim_words_length_le dividend
  have divisorBound := trim_words_length_le divisor
  have quotientBound := quotient_size_le (trimWords dividend) (trimWords divisor)
  have productBound :
      (trimWords divisor).length * (trimWords dividend).length ≤
        divisor.length * dividend.length := by
    calc
      _ ≤ divisor.length * (trimWords dividend).length :=
        Nat.mul_le_mul_right _ divisorBound
      _ ≤ divisor.length * dividend.length :=
        Nat.mul_le_mul_left _ dividendBound
  have innerBound :
      (trimWords divisor).length * (trimWords dividend).length +
          (trimWords dividend).length +
          quotientSize (trimWords dividend) (trimWords divisor) ≤
        divisor.length * dividend.length + 2 * dividend.length + 1 := by
    omega
  have firstScaled := Nat.mul_le_mul_right
    ((trimWords divisor).length * (trimWords dividend).length +
      (trimWords dividend).length +
      quotientSize (trimWords dividend) (trimWords divisor)) dividendBound
  have secondScaled := Nat.mul_le_mul_left dividend.length innerBound
  exact exact.trans (firstScaled.trans secondScaled)

/-- The source computes at most one field product per divisor coefficient and
two top-coefficient products per division iteration. Its two top-coefficient
inverse calls are charged separately. These are source-level upper charges;
they do not assert machine-bit costs. -/
def fieldMultiplicationCharge (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) : Nat :=
  (divideWordsWithSteps dividend divisor divisorNonempty).2 *
    ((trimWords divisor).length + 2)

def fieldInverseCharge (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) : Nat :=
  2 * (divideWordsWithSteps dividend divisor divisorNonempty).2

theorem field_multiplication_charge_le (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    fieldMultiplicationCharge dividend divisor divisorNonempty ≤
      dividend.length * (divisor.length + 2) := by
  unfold fieldMultiplicationCharge
  have steps := divide_words_with_steps_le dividend divisor divisorNonempty
  have coefficients := trim_words_length_le divisor
  calc
    _ ≤ dividend.length * ((trimWords divisor).length + 2) :=
      Nat.mul_le_mul_right _ steps
    _ ≤ dividend.length * (divisor.length + 2) :=
      Nat.mul_le_mul_left _ (by omega)

theorem field_inverse_charge_le (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    fieldInverseCharge dividend divisor divisorNonempty ≤
      2 * dividend.length := by
  unfold fieldInverseCharge
  exact Nat.mul_le_mul_left 2
    (divide_words_with_steps_le dividend divisor divisorNonempty)

/-- The source-shaped word division returns the original answer, with every
charged list and fixed-width field operation bounded by input lengths. -/
theorem manual_division_work_bound (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    (divideWordsWithSteps dividend divisor divisorNonempty).1 =
        divideWords dividend divisor divisorNonempty ∧
    (divideWordsWithSteps dividend divisor divisorNonempty).2 ≤
        dividend.length ∧
    loopCellVisits (trimWords dividend).length (trimWords divisor)
        divisorNonempty (trimWords dividend)
        (List.replicate (quotientSize (trimWords dividend)
          (trimWords divisor)) 0) ≤
      dividend.length *
        (divisor.length * dividend.length + 2 * dividend.length + 1) ∧
    fieldMultiplicationCharge dividend divisor divisorNonempty ≤
        dividend.length * (divisor.length + 2) ∧
    fieldInverseCharge dividend divisor divisorNonempty ≤
        2 * dividend.length := by
  exact ⟨divide_words_with_steps_result dividend divisor divisorNonempty,
    divide_words_with_steps_le dividend divisor divisorNonempty,
    divide_words_cell_visits_input_le dividend divisor divisorNonempty,
    field_multiplication_charge_le dividend divisor divisorNonempty,
    field_inverse_charge_le dividend divisor divisorNonempty⟩

end Cryptopals.GF128WordDivisionCellWork63
