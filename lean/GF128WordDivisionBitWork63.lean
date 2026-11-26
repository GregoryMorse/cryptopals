import GF128WordSchoolbookBitWork63
import GF128PowerWork63
import GF128WordDivisionSteps63

set_option autoImplicit false

namespace Cryptopals.GF128WordDivisionBitWork63

open GF128WordPolynomial GF128WordDivision GF128WordDivisionSteps63
open GF128WordSchoolbookBitWork63 GF128BitWork63 GF128PowerWork63

abbrev Word := GF128Bit.Word
abbrev BitCap := 770 * 128

/-- Each of the executable remainder and quotient steps independently computes
    its leading coefficient using one inversion and one multiplication. -/
def coefficientWithBitWork (remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    Word × Nat :=
  let inversion := inverseWithWork (divisor.getLast divisorNonempty)
  let product := multiplyWithWork (remainder.getLast remainderNonempty)
    inversion.result
  (product.result, inversion.bitCharge + bitUnits product)

theorem coefficient_bit_result (remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    (coefficientWithBitWork remainder divisor
      remainderNonempty divisorNonempty).1 =
        GF128Bit.multiply (remainder.getLast remainderNonempty)
          (GF128Power.inverseWord (divisor.getLast divisorNonempty)) := by
  simp only [coefficientWithBitWork, inverse_work_result,
    multiply_work_result]

theorem coefficient_bit_charge_le (remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    (coefficientWithBitWork remainder divisor
      remainderNonempty divisorNonempty).2 ≤ 257 * BitCap := by
  have inversion := inverse_work_bit_charge_le
    (divisor.getLast divisorNonempty)
  have product := multiply_work_bit_units_le
    (remainder.getLast remainderNonempty)
    (inverseWithWork (divisor.getLast divisorNonempty)).result
  simp only [coefficientWithBitWork]
  simp only [BitCap] at *
  omega

structure DivisionStepBitWork where
  result : List Word
  bitCharge : Nat

/-- The executable remainder update, including its shifted field-multiply row. -/
def remainderStepWithBitWork (remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    DivisionStepBitWork :=
  let coefficient := coefficientWithBitWork remainder divisor
    remainderNonempty divisorNonempty
  let row := xorRowWithBitWork remainder
    (remainder.length - divisor.length) coefficient.1 divisor
  ⟨trimWords row.1, coefficient.2 + row.2⟩

theorem remainder_step_bit_result (remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    (remainderStepWithBitWork remainder divisor
      remainderNonempty divisorNonempty).result =
        divisionStep remainder divisor remainderNonempty divisorNonempty := by
  simp only [remainderStepWithBitWork, divisionStep, remainderStep,
    coefficient_bit_result, xor_row_bit_result]

theorem remainder_step_bit_charge_le (remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    (remainderStepWithBitWork remainder divisor
      remainderNonempty divisorNonempty).bitCharge ≤
        (divisor.length + 257) * BitCap := by
  have coefficient := coefficient_bit_charge_le remainder divisor
    remainderNonempty divisorNonempty
  have row := xor_row_bit_charge_le remainder
    (remainder.length - divisor.length)
    (coefficientWithBitWork remainder divisor
      remainderNonempty divisorNonempty).1 divisor
  simp only [remainderStepWithBitWork]
  simp only [BitCap] at *
  omega

/-- The separate quotient update repeats the leading-coefficient computation. -/
def quotientStepWithBitWork (quotient remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    DivisionStepBitWork :=
  let coefficient := coefficientWithBitWork remainder divisor
    remainderNonempty divisorNonempty
  ⟨xorAt quotient (remainder.length - divisor.length) coefficient.1,
    coefficient.2⟩

theorem quotient_step_bit_result (quotient remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    (quotientStepWithBitWork quotient remainder divisor
      remainderNonempty divisorNonempty).result =
        divisionQuotientStep quotient remainder divisor
          remainderNonempty divisorNonempty := by
  simp only [quotientStepWithBitWork, divisionQuotientStep,
    quotientStep, coefficient_bit_result]

theorem quotient_step_bit_charge_le (quotient remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    (quotientStepWithBitWork quotient remainder divisor
      remainderNonempty divisorNonempty).bitCharge ≤ 257 * BitCap := by
  exact coefficient_bit_charge_le remainder divisor
    remainderNonempty divisorNonempty

theorem both_steps_bit_charge_le (quotient remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    (remainderStepWithBitWork remainder divisor
      remainderNonempty divisorNonempty).bitCharge +
      (quotientStepWithBitWork quotient remainder divisor
        remainderNonempty divisorNonempty).bitCharge ≤
          (divisor.length + 514) * BitCap := by
  have first := remainder_step_bit_charge_le remainder divisor
    remainderNonempty divisorNonempty
  have second := quotient_step_bit_charge_le quotient remainder divisor
    remainderNonempty divisorNonempty
  simp only [BitCap] at *
  omega

structure DivisionLoopBitWork where
  quotient : List Word
  remainder : List Word
  bitCharge : Nat

/-- The same cancellation branches and independent quotient/remainder updates
    as `divisionLoop`, with their exact source-shaped field bit charges. -/
def loopWithBitWork (fuel : Nat) (divisor : List Word)
    (divisorNonempty : divisor ≠ []) (remainder quotient : List Word) :
    DivisionLoopBitWork :=
  match fuel with
  | 0 => ⟨quotient, remainder, 0⟩
  | fuel + 1 =>
      if enough : divisor.length ≤ remainder.length then
        have remainderNonempty : remainder ≠ [] := by
          intro empty
          have divisorPositive := List.length_pos_iff_ne_nil.mpr divisorNonempty
          simp only [empty, List.length_nil] at enough
          omega
        let remainderWork := remainderStepWithBitWork remainder divisor
          remainderNonempty divisorNonempty
        let quotientWork := quotientStepWithBitWork quotient remainder divisor
          remainderNonempty divisorNonempty
        let later := loopWithBitWork fuel divisor divisorNonempty
          remainderWork.result quotientWork.result
        ⟨later.quotient, later.remainder,
          remainderWork.bitCharge + quotientWork.bitCharge + later.bitCharge⟩
      else ⟨quotient, remainder, 0⟩

theorem loop_bit_result (fuel : Nat) (divisor : List Word)
    (divisorNonempty : divisor ≠ []) (remainder quotient : List Word) :
    let work := loopWithBitWork fuel divisor divisorNonempty
      remainder quotient
    (work.quotient, work.remainder) =
      divisionLoop fuel divisor divisorNonempty remainder quotient := by
  induction fuel generalizing remainder quotient with
  | zero => rfl
  | succ fuel ih =>
      by_cases enough : divisor.length ≤ remainder.length
      · have remainderNonempty : remainder ≠ [] := by
          intro empty
          have positive := List.length_pos_iff_ne_nil.mpr divisorNonempty
          simp only [empty, List.length_nil] at enough
          omega
        have tail := ih
          (remainderStepWithBitWork remainder divisor
            remainderNonempty divisorNonempty).result
          (quotientStepWithBitWork quotient remainder divisor
            remainderNonempty divisorNonempty).result
        simpa only [loopWithBitWork, divisionLoop, enough, dite_true,
          remainder_step_bit_result, quotient_step_bit_result] using tail
      · simp [loopWithBitWork, divisionLoop, enough]

theorem loop_bit_charge_le (fuel : Nat) (divisor : List Word)
    (divisorNonempty : divisor ≠ []) (remainder quotient : List Word) :
    (loopWithBitWork fuel divisor divisorNonempty
      remainder quotient).bitCharge ≤
        fuel * ((divisor.length + 514) * BitCap) := by
  induction fuel generalizing remainder quotient with
  | zero => simp [loopWithBitWork]
  | succ fuel ih =>
      by_cases enough : divisor.length ≤ remainder.length
      · have remainderNonempty : remainder ≠ [] := by
          intro empty
          have positive := List.length_pos_iff_ne_nil.mpr divisorNonempty
          simp only [empty, List.length_nil] at enough
          omega
        have head := both_steps_bit_charge_le quotient remainder divisor
          remainderNonempty divisorNonempty
        have tail := ih
          (remainderStepWithBitWork remainder divisor
            remainderNonempty divisorNonempty).result
          (quotientStepWithBitWork quotient remainder divisor
            remainderNonempty divisorNonempty).result
        simp only [loopWithBitWork, enough, dite_true]
        rw [Nat.succ_mul]
        omega
      · simp [loopWithBitWork, enough]

structure DivisionBitWork where
  quotient : List Word
  remainder : List Word
  bitCharge : Nat

def divideWordsWithBitWork (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) : DivisionBitWork :=
  let normalizedDividend := trimWords dividend
  let normalizedDivisor := trimWords divisor
  let quotient : List Word := List.replicate
    (quotientSize normalizedDividend normalizedDivisor) 0
  let work := loopWithBitWork normalizedDividend.length normalizedDivisor
    divisorNonempty normalizedDividend quotient
  ⟨trimWords work.quotient, work.remainder, work.bitCharge⟩

theorem divide_words_bit_result (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    let work := divideWordsWithBitWork dividend divisor divisorNonempty
    (work.quotient, work.remainder) =
      divideWords dividend divisor divisorNonempty := by
  have result := loop_bit_result (trimWords dividend).length
    (trimWords divisor) divisorNonempty (trimWords dividend)
    (List.replicate
      (quotientSize (trimWords dividend) (trimWords divisor)) 0)
  exact congrArg (fun pair : List Word × List Word =>
    (trimWords pair.1, pair.2)) result

theorem divide_words_bit_charge_le (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    (divideWordsWithBitWork dividend divisor divisorNonempty).bitCharge ≤
      dividend.length * ((divisor.length + 514) * BitCap) := by
  have work := loop_bit_charge_le (trimWords dividend).length
    (trimWords divisor) divisorNonempty (trimWords dividend)
    (List.replicate
      (quotientSize (trimWords dividend) (trimWords divisor)) 0)
  have dividendBound := trim_words_length_le dividend
  have divisorBound := trim_words_length_le divisor
  have capBound : (trimWords divisor).length + 514 ≤
      divisor.length + 514 := by omega
  have scaledCap := Nat.mul_le_mul_right BitCap capBound
  have stepsBound := Nat.mul_le_mul
    dividendBound scaledCap
  exact work.trans stepsBound

end Cryptopals.GF128WordDivisionBitWork63
