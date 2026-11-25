import PaddingFastWindowReadout47
import PaddingEuclidDepth47

set_option autoImplicit false

namespace Cryptopals.PaddingFastWindowBisection47

open PaddingFastWindowCount47 PaddingFastWindowReadout47
open PaddingEuclidDepth47

/-- Four Euclidean floor-sum evaluations implement the difference of two
prefix-window counts for one half-open candidate interval. -/
def countBetweenEuclidCalls (multiplier modulus lower upper first stop : Nat) : Nat :=
  (fastWithCalls stop modulus multiplier (modulus - lower)).2 +
    (fastWithCalls stop modulus multiplier (modulus - (upper + 1))).2 +
      (fastWithCalls first modulus multiplier (modulus - lower)).2 +
        (fastWithCalls first modulus multiplier (modulus - (upper + 1))).2

theorem count_between_euclid_calls_le (bits multiplier modulus lower upper first stop : Nat)
    (positive : 0 < modulus) (fits : modulus < 2 ^ bits) :
    countBetweenEuclidCalls multiplier modulus lower upper first stop ≤
      4 * (2 * bits + 1) := by
  have firstLower := fastWithCalls_bit_bound bits stop modulus multiplier
    (modulus - lower) positive fits
  have firstUpper := fastWithCalls_bit_bound bits stop modulus multiplier
    (modulus - (upper + 1)) positive fits
  have secondLower := fastWithCalls_bit_bound bits first modulus multiplier
    (modulus - lower) positive fits
  have secondUpper := fastWithCalls_bit_bound bits first modulus multiplier
    (modulus - (upper + 1)) positive fits
  unfold countBetweenEuclidCalls
  omega

/-- Instrument the existing fast bisection's Euclidean calls without changing
its branch policy or enumerating quotient positions. -/
def findUniqueEuclidCalls (multiplier modulus lower upper first stop : Nat) : Nat :=
  if stop ≤ first then 0
  else if stop = first + 1 then 0
  else
    let middle := midpoint first stop
    countBetweenEuclidCalls multiplier modulus lower upper first middle +
      if countBetween multiplier modulus lower upper first middle = 0 then
        findUniqueEuclidCalls multiplier modulus lower upper middle stop
      else
        findUniqueEuclidCalls multiplier modulus lower upper first middle
termination_by stop - first
decreasing_by
  all_goals
    have middleBounds : first < midpoint first stop ∧
        midpoint first stop < stop :=
      midpoint_between first stop (by omega)
    omega

/-- For a candidate interval of width at most `2^exponent`, the bisection
performs at most `exponent` count queries, each using four Euclidean sums. -/
theorem find_unique_euclid_calls_pow_bound
    (bits exponent multiplier modulus lower upper first stop : Nat)
    (positive : 0 < modulus) (fits : modulus < 2 ^ bits)
    (ordered : first ≤ stop) (width : stop - first ≤ 2 ^ exponent) :
    findUniqueEuclidCalls multiplier modulus lower upper first stop ≤
      exponent * (4 * (2 * bits + 1)) := by
  induction exponent generalizing first stop with
  | zero =>
      have narrow : stop - first ≤ 1 := by simpa using width
      by_cases empty : stop ≤ first
      · simp [findUniqueEuclidCalls, empty]
      · have unit : stop = first + 1 := by omega
        simp [findUniqueEuclidCalls, unit]
  | succ exponent ih =>
      by_cases empty : stop ≤ first
      · simp [findUniqueEuclidCalls, empty]
      by_cases unit : stop = first + 1
      · simp [findUniqueEuclidCalls, unit]
      let middle := midpoint first stop
      have middleBounds : first < middle ∧ middle < stop :=
        midpoint_between first stop (by omega)
      have leftWidth : middle - first ≤ 2 ^ exponent := by
        dsimp [middle, midpoint]
        rw [pow_succ] at width
        omega
      have rightWidth : stop - middle ≤ 2 ^ exponent := by
        dsimp [middle, midpoint]
        rw [pow_succ] at width
        omega
      have oneCount := count_between_euclid_calls_le bits multiplier modulus
        lower upper first middle positive fits
      have oneCount' : countBetweenEuclidCalls multiplier modulus lower upper
          first (midpoint first stop) ≤ 4 * (2 * bits + 1) := by
        simpa only [middle] using oneCount
      by_cases goesRight : countBetween multiplier modulus lower upper first middle = 0
      · have tail := ih middle stop (by omega) rightWidth
        have tail' : findUniqueEuclidCalls multiplier modulus lower upper
            (midpoint first stop) stop ≤ exponent * (4 * (2 * bits + 1)) := by
          simpa only [middle] using tail
        rw [findUniqueEuclidCalls.eq_1]
        have nonempty : ¬ stop ≤ first := empty
        have nonunit : ¬ stop = first + 1 := unit
        have branch : countBetween multiplier modulus lower upper first
            (midpoint first stop) = 0 := goesRight
        simp only [nonempty, nonunit, branch, ite_false, ite_true]
        rw [Nat.succ_mul]
        omega
      · have tail := ih first middle (by omega) leftWidth
        have tail' : findUniqueEuclidCalls multiplier modulus lower upper
            first (midpoint first stop) ≤ exponent * (4 * (2 * bits + 1)) := by
          simpa only [middle] using tail
        rw [findUniqueEuclidCalls.eq_1]
        have nonempty : ¬ stop ≤ first := empty
        have nonunit : ¬ stop = first + 1 := unit
        have branch : ¬ countBetween multiplier modulus lower upper first
            (midpoint first stop) = 0 := goesRight
        simp only [nonempty, nonunit, branch, ite_false]
        rw [Nat.succ_mul]
        omega

 /-- The complete unique-hit readout first checks the whole interval, then
 bisects only when that count equals one. -/
def readoutUniqueEuclidCalls (multiplier modulus lower upper first stop : Nat) : Nat :=
  if first ≤ stop then
    countBetweenEuclidCalls multiplier modulus lower upper first stop +
      if countBetween multiplier modulus lower upper first stop = 1 then
        findUniqueEuclidCalls multiplier modulus lower upper first stop
      else 0
  else 0

theorem readout_unique_euclid_calls_pow_bound
    (bits exponent multiplier modulus lower upper first stop : Nat)
    (positive : 0 < modulus) (fits : modulus < 2 ^ bits)
    (width : stop - first ≤ 2 ^ exponent) :
    readoutUniqueEuclidCalls multiplier modulus lower upper first stop ≤
      (exponent + 1) * (4 * (2 * bits + 1)) := by
  by_cases ordered : first ≤ stop
  · have firstCount := count_between_euclid_calls_le bits multiplier modulus
      lower upper first stop positive fits
    by_cases one : countBetween multiplier modulus lower upper first stop = 1
    · have remaining := find_unique_euclid_calls_pow_bound bits exponent
        multiplier modulus lower upper first stop positive fits ordered width
      simp only [readoutUniqueEuclidCalls, ordered, one, ite_true]
      rw [add_mul, one_mul]
      omega
    · simp only [readoutUniqueEuclidCalls, ordered, one, ite_true, ite_false]
      rw [add_mul, one_mul]
      omega
  · simp [readoutUniqueEuclidCalls, ordered]

end Cryptopals.PaddingFastWindowBisection47
