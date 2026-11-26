import GF128WordDivision

set_option autoImplicit false

namespace Cryptopals.GF128WordDivisionSteps63

open GF128WordPolynomial GF128WordDivision

/-- The same long-division transition with an exact count of executed
quotient-cancellation iterations. -/
def loopWithSteps (fuel : Nat) (divisor : List GF128Bit.Word)
    (divisorNonempty : divisor ≠ [])
    (remainder quotient : List GF128Bit.Word) :
    (List GF128Bit.Word × List GF128Bit.Word) × Nat :=
  match fuel with
  | 0 => ((quotient, remainder), 0)
  | fuel + 1 =>
      if enough : divisor.length ≤ remainder.length then
        have remainderNonempty : remainder ≠ [] := by
          intro empty
          have divisorPositive := List.length_pos_iff_ne_nil.mpr divisorNonempty
          simp only [empty, List.length_nil] at enough
          omega
        let tail := loopWithSteps fuel divisor divisorNonempty
          (divisionStep remainder divisor remainderNonempty divisorNonempty)
          (divisionQuotientStep quotient remainder divisor
            remainderNonempty divisorNonempty)
        (tail.1, tail.2 + 1)
      else ((quotient, remainder), 0)

theorem loop_with_steps_result (fuel : Nat) (divisor : List GF128Bit.Word)
    (divisorNonempty : divisor ≠ [])
    (remainder quotient : List GF128Bit.Word) :
    (loopWithSteps fuel divisor divisorNonempty remainder quotient).1 =
      divisionLoop fuel divisor divisorNonempty remainder quotient := by
  induction fuel generalizing remainder quotient with
  | zero => rfl
  | succ fuel ih =>
      by_cases enough : divisor.length ≤ remainder.length
      · simp only [loopWithSteps, divisionLoop, enough, dite_true]
        exact ih _ _
      · simp [loopWithSteps, divisionLoop, enough]

theorem loop_with_steps_le_fuel (fuel : Nat) (divisor : List GF128Bit.Word)
    (divisorNonempty : divisor ≠ [])
    (remainder quotient : List GF128Bit.Word) :
    (loopWithSteps fuel divisor divisorNonempty remainder quotient).2 ≤ fuel := by
  induction fuel generalizing remainder quotient with
  | zero => simp [loopWithSteps]
  | succ fuel ih =>
      by_cases enough : divisor.length ≤ remainder.length
      · simp only [loopWithSteps, enough, dite_true]
        have tail := ih
          (divisionStep remainder divisor
            (by intro empty
                have positive := List.length_pos_iff_ne_nil.mpr divisorNonempty
                simp only [empty, List.length_nil] at enough
                omega)
            divisorNonempty)
          (divisionQuotientStep quotient remainder divisor
            (by intro empty
                have positive := List.length_pos_iff_ne_nil.mpr divisorNonempty
                simp only [empty, List.length_nil] at enough
                omega)
            divisorNonempty)
        omega
      · simp [loopWithSteps, enough]

theorem trim_words_length_le (value : List GF128Bit.Word) :
    (trimWords value).length ≤ value.length := by
  induction value with
  | nil => simp [trimWords]
  | cons coefficient rest ih =>
      by_cases drop : coefficient = 0 ∧ trimWords rest = []
      · simp [trimWords, drop]
      · simp only [trimWords, drop, ite_false, List.length_cons]
        omega

def divideWordsWithSteps (dividend divisor : List GF128Bit.Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    (List GF128Bit.Word × List GF128Bit.Word) × Nat :=
  let normalizedDividend := trimWords dividend
  let normalizedDivisor := trimWords divisor
  let quotient : List GF128Bit.Word :=
    List.replicate (quotientSize normalizedDividend normalizedDivisor) 0
  let result := loopWithSteps normalizedDividend.length normalizedDivisor
    divisorNonempty normalizedDividend quotient
  ((trimWords result.1.1, result.1.2), result.2)

theorem divide_words_with_steps_result (dividend divisor : List GF128Bit.Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    (divideWordsWithSteps dividend divisor divisorNonempty).1 =
      divideWords dividend divisor divisorNonempty := by
  simp only [divideWordsWithSteps, divideWords, loop_with_steps_result]

theorem divide_words_with_steps_le (dividend divisor : List GF128Bit.Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    (divideWordsWithSteps dividend divisor divisorNonempty).2 ≤
      dividend.length := by
  change (loopWithSteps (trimWords dividend).length (trimWords divisor)
    divisorNonempty (trimWords dividend)
    (List.replicate (quotientSize (trimWords dividend) (trimWords divisor)) 0)).2 ≤
      dividend.length
  have steps := loop_with_steps_le_fuel (trimWords dividend).length
    (trimWords divisor) divisorNonempty (trimWords dividend)
    (List.replicate (quotientSize (trimWords dividend) (trimWords divisor)) 0)
  have shortened := trim_words_length_le dividend
  omega

end Cryptopals.GF128WordDivisionSteps63
