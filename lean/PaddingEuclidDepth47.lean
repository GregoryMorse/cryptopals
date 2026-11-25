import PaddingFloorSumEuclid47
import Mathlib.Data.Nat.Log

set_option autoImplicit false

namespace Cryptopals.PaddingEuclidDepth47

open PaddingFloorSumEuclid47

/-- The number of nonzero-modulus calls in the Euclidean remainder chain
followed by `fastFloorSum`. The zero-remainder branch contributes no call. -/
def depth (modulus slope : Nat) : Nat :=
  if _zeroModulus : modulus = 0 then 0 else
    1 + depth (slope % modulus) modulus
termination_by modulus
decreasing_by
  exact Nat.mod_lt slope (Nat.pos_of_ne_zero _zeroModulus)

/-- Doubling a positive number raises its base-two logarithm by one. -/
theorem log_halving (small large : Nat) (smallPositive : 0 < small)
    (twice : 2 * small ≤ large) :
    Nat.log 2 small + 1 ≤ Nat.log 2 large := by
  have doubled : Nat.log 2 (small * 2) = Nat.log 2 small + 1 :=
    Nat.log_mul_base Nat.one_lt_two (Nat.ne_of_gt smallPositive)
  have monotone : Nat.log 2 (small * 2) ≤ Nat.log 2 large :=
    Nat.log_mono_right (by simpa only [Nat.mul_comm] using twice)
  omega

/-- Two successive nonzero Euclidean remainders halve the old modulus
whenever the first remainder did not already do so. -/
theorem second_remainder_halves (modulus remainder : Nat)
    (_positiveRemainder : 0 < remainder) (below : remainder < modulus)
    (firstNotHalf : modulus < 2 * remainder) :
    2 * (modulus % remainder) ≤ modulus := by
  have subtraction : modulus % remainder = modulus - remainder := by
    rw [Nat.mod_eq_sub_mod (Nat.le_of_lt below)]
    exact Nat.mod_eq_of_lt (by omega)
  rw [subtraction]
  omega

/-- Uniform logarithmic bound for the exact Euclidean call chain. -/
theorem depth_log_bound :
    ∀ modulus slope : Nat,
      depth modulus slope ≤ 2 * Nat.log 2 modulus + 1 := by
  intro modulus
  induction modulus using Nat.strong_induction_on with
  | h modulus inductionHypothesis =>
      intro slope
      by_cases zeroModulus : modulus = 0
      · simp [depth, zeroModulus]
      have positiveModulus : 0 < modulus := Nat.pos_of_ne_zero zeroModulus
      let remainder := slope % modulus
      have remainderBelow : remainder < modulus :=
        Nat.mod_lt slope positiveModulus
      have recurrence : depth modulus slope =
          1 + depth remainder modulus := by
        rw [depth]
        simp only [zeroModulus, ↓reduceDIte]
        rfl
      by_cases zeroRemainder : remainder = 0
      · rw [recurrence, zeroRemainder]
        simp [depth]
      have positiveRemainder : 0 < remainder :=
        Nat.pos_of_ne_zero zeroRemainder
      by_cases firstHalf : 2 * remainder ≤ modulus
      · have smaller := inductionHypothesis remainder remainderBelow modulus
        have logStep := log_halving remainder modulus
          positiveRemainder firstHalf
        rw [recurrence]
        omega
      · have firstNotHalf : modulus < 2 * remainder := by omega
        let second := modulus % remainder
        have secondHalf : 2 * second ≤ modulus :=
          second_remainder_halves modulus remainder positiveRemainder
            remainderBelow firstNotHalf
        have secondBelow : second < remainder :=
          Nat.mod_lt modulus positiveRemainder
        have recurrenceSecond : depth remainder modulus =
            1 + depth second remainder := by
          rw [depth]
          simp only [zeroRemainder, ↓reduceDIte]
          rfl
        by_cases zeroSecond : second = 0
        · rw [recurrence, recurrenceSecond, zeroSecond]
          simp only [depth, ↓reduceDIte, Nat.add_zero]
          have atLeastTwo : 2 ≤ modulus := by omega
          have logPositive : 1 ≤ Nat.log 2 modulus :=
            Nat.le_log_of_pow_le Nat.one_lt_two (by simpa using atLeastTwo)
          omega
        · have positiveSecond : 0 < second := Nat.pos_of_ne_zero zeroSecond
          have smaller := inductionHypothesis second
            (lt_trans secondBelow remainderBelow) remainder
          have logStep := log_halving second modulus positiveSecond secondHalf
          rw [recurrence, recurrenceSecond]
          omega

/-- An instrumented evaluator with the same arithmetic and remainder path as
`fastFloorSum`. The second component counts nonzero-modulus calls. -/
def fastWithCalls (count modulus slope offset : Nat) : Nat × Nat :=
  if _zeroModulus : modulus = 0 then (0, 0) else
    let reducedSlope := slope % modulus
    let reducedOffset := offset % modulus
    let base :=
      (slope / modulus) * (count * (count - 1) / 2) +
        (offset / modulus) * count
    if reducedSlope = 0 then (base, 1) else
      let tail := fastWithCalls
        ((reducedSlope * count + reducedOffset) / modulus)
        reducedSlope modulus ((reducedSlope * count + reducedOffset) % modulus)
      (base + tail.1, 1 + tail.2)
termination_by modulus
decreasing_by
  exact Nat.mod_lt slope (Nat.pos_of_ne_zero _zeroModulus)

/-- The instrumented value is the actual Euclidean evaluator and its call
count is exactly the Euclidean remainder depth. -/
theorem fastWithCalls_eq :
    ∀ modulus count slope offset : Nat,
      fastWithCalls count modulus slope offset =
        (fastFloorSum count modulus slope offset, depth modulus slope) := by
  intro modulus
  induction modulus using Nat.strong_induction_on with
  | h modulus inductionHypothesis =>
      intro count slope offset
      by_cases zeroModulus : modulus = 0
      · subst modulus
        simp [fastWithCalls, fastFloorSum, depth]
      have positiveModulus : 0 < modulus := Nat.pos_of_ne_zero zeroModulus
      let reducedSlope := slope % modulus
      have reducedBelow : reducedSlope < modulus :=
        Nat.mod_lt slope positiveModulus
      by_cases zeroSlope : reducedSlope = 0
      · have zeroSlope' : slope % modulus = 0 := zeroSlope
        rw [fastWithCalls, fastFloorSum, depth]
        simp only [zeroModulus, ↓reduceDIte, zeroSlope', ↓reduceIte]
        simp [depth]
      · have nonzeroSlope : slope % modulus ≠ 0 := zeroSlope
        rw [fastWithCalls, fastFloorSum, depth]
        simp only [zeroModulus, ↓reduceDIte, nonzeroSlope, ↓reduceIte]
        rw [inductionHypothesis reducedSlope reducedBelow
          ((reducedSlope * count + offset % modulus) / modulus)
          modulus ((reducedSlope * count + offset % modulus) % modulus)]

/-- A direct bit-length bound on the instrumented evaluator's calls. -/
theorem fastWithCalls_log_bound (count modulus slope offset : Nat) :
    (fastWithCalls count modulus slope offset).2 ≤
      2 * Nat.log 2 modulus + 1 := by
  rw [fastWithCalls_eq]
  exact depth_log_bound modulus slope

theorem fastWithCalls_correct (count modulus slope offset : Nat)
    (positive : 0 < modulus) :
    (fastWithCalls count modulus slope offset).1 =
      floorSum count modulus slope offset := by
  rw [fastWithCalls_eq]
  exact fastFloorSum_correct modulus count slope offset positive

/-- For a positive modulus below `2^bits`, the exact evaluator uses fewer
than `2*bits+1` nonzero-modulus calls, independent of the candidate count. -/
theorem fastWithCalls_bit_bound (bits count modulus slope offset : Nat)
    (positive : 0 < modulus) (fits : modulus < 2 ^ bits) :
    (fastWithCalls count modulus slope offset).2 < 2 * bits + 1 := by
  have logarithm : Nat.log 2 modulus < bits :=
    Nat.log_lt_of_lt_pow (Nat.ne_of_gt positive) fits
  have calls := fastWithCalls_log_bound count modulus slope offset
  omega

end Cryptopals.PaddingEuclidDepth47
