import Lean.Elab.Tactic.Omega
import Mathlib.Data.Finset.Range
import Mathlib.Algebra.BigOperators.Group.Finset.Basic

set_option autoImplicit false

namespace Cryptopals.PaddingFloorWindowCount47

open scoped BigOperators

/-- A threshold test for a modular residue, written as a difference of two
integer quotients. This is the arithmetic basis for a bulk interval count. -/
theorem floor_threshold (x modulus threshold : Nat)
    (positive : 0 < modulus) (thresholdBound : threshold ≤ modulus) :
    (x + modulus - threshold) / modulus =
      x / modulus + if threshold ≤ x % modulus then 1 else 0 := by
  have remainder := Nat.mod_add_div x modulus
  have remainderBound := Nat.mod_lt x positive
  have decomp : x = (x / modulus) * modulus + x % modulus := by
    simpa only [Nat.mul_comm, Nat.add_comm] using remainder.symm
  by_cases crosses : threshold ≤ x % modulus
  · simp only [crosses, ↓reduceIte]
    apply Nat.div_eq_of_lt_le
    · simp only [Nat.add_mul, Nat.one_mul]
      omega
    · simp only [Nat.add_mul, Nat.one_mul]
      omega
  · simp only [crosses, ↓reduceIte, Nat.add_zero]
    apply Nat.div_eq_of_lt_le
    · omega
    · simp only [Nat.add_mul, Nat.one_mul]
      omega

/-- A residue lies in an inclusive window exactly when the two adjacent
quotient thresholds differ by one. -/
theorem floor_window_indicator (x modulus lower upper : Nat)
    (positive : 0 < modulus) (ordered : lower ≤ upper)
    (upperBound : upper < modulus) :
    (x + modulus - lower) / modulus -
      (x + modulus - (upper + 1)) / modulus =
        if lower ≤ x % modulus ∧ x % modulus ≤ upper then 1 else 0 := by
  have lowerBound : lower ≤ modulus := by omega
  have upperPlusBound : upper + 1 ≤ modulus := by omega
  rw [floor_threshold x modulus lower positive lowerBound,
    floor_threshold x modulus (upper + 1) positive upperPlusBound]
  by_cases left : lower ≤ x % modulus
  · by_cases right : x % modulus ≤ upper
    · have beyond : ¬ upper + 1 ≤ x % modulus := by omega
      simp [left, right, beyond]
    · have beyond : upper + 1 ≤ x % modulus := by omega
      simp [left, right, beyond]
  · have beyond : ¬ upper + 1 ≤ x % modulus := by omega
    simp [left, beyond]

def windowHits (multiplier modulus lower upper count : Nat) : Finset Nat :=
  (Finset.range count).filter fun candidate =>
    lower ≤ (candidate * multiplier) % modulus ∧
      (candidate * multiplier) % modulus ≤ upper

/-- Exact bulk-count identity over a finite candidate prefix. The floor sums
can subsequently be evaluated by a Euclidean recursion without listing the
individual quotient windows. -/
theorem window_count_floor_sum (multiplier modulus lower upper count : Nat)
    (positive : 0 < modulus) (ordered : lower ≤ upper)
    (upperBound : upper < modulus) :
    (windowHits multiplier modulus lower upper count).card =
      ∑ candidate ∈ Finset.range count,
        ((candidate * multiplier + modulus - lower) / modulus -
          (candidate * multiplier + modulus - (upper + 1)) / modulus) := by
  induction count with
  | zero => simp [windowHits]
  | succ count hypothesis =>
      have indicator := floor_window_indicator
        (count * multiplier) modulus lower upper positive ordered upperBound
      by_cases accepted :
          lower ≤ (count * multiplier) % modulus ∧
            (count * multiplier) % modulus ≤ upper
      · simp only [windowHits] at hypothesis
        simp [windowHits, Finset.range_add_one, Finset.filter_insert,
          accepted, hypothesis, indicator]
        omega
      · simp only [windowHits] at hypothesis
        simp [windowHits, Finset.range_add_one, Finset.filter_insert,
          accepted, hypothesis, indicator]

end Cryptopals.PaddingFloorWindowCount47
