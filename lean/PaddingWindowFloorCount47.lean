import Mathlib.Data.Nat.Basic
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Tactic.Ring

set_option autoImplicit false

namespace Cryptopals.PaddingWindowFloorCount47

/-- The shifted remainder contributes exactly one extra quotient once it
crosses the threshold. -/
theorem remainder_threshold_div (remainder modulus threshold : Nat)
    (positive : 0 < modulus) (small : remainder < modulus)
    (thresholdWithin : threshold ≤ modulus) :
    (remainder + modulus - threshold) / modulus =
      if threshold ≤ remainder then 1 else 0 := by
  by_cases crossed : threshold ≤ remainder
  · simp only [crossed, ↓reduceIte]
    have lower : modulus ≤ remainder + modulus - threshold := by omega
    have upper : remainder + modulus - threshold < 2 * modulus := by omega
    have atLeastOne : 1 ≤ (remainder + modulus - threshold) / modulus :=
      (Nat.le_div_iff_mul_le positive).2 (by simpa using lower)
    have belowTwo : (remainder + modulus - threshold) / modulus < 2 :=
      (Nat.div_lt_iff_lt_mul positive).2 (by simpa using upper)
    omega
  · simp only [crossed, ↓reduceIte]
    exact Nat.div_eq_of_lt (by omega)

/-- An arbitrary numerator has the same one-bit threshold identity, after
separating quotient and remainder. -/
theorem shifted_quotient (numerator modulus threshold : Nat)
    (positive : 0 < modulus) (thresholdWithin : threshold ≤ modulus) :
    (numerator + modulus - threshold) / modulus =
      numerator / modulus +
        if threshold ≤ numerator % modulus then 1 else 0 := by
  have division := Nat.mod_add_div numerator modulus
  have rearrange : numerator + modulus - threshold =
      (numerator % modulus + modulus - threshold) +
        modulus * (numerator / modulus) := by omega
  rw [rearrange, Nat.mul_comm modulus (numerator / modulus),
    Nat.add_mul_div_right _ _ positive]
  rw [remainder_threshold_div (numerator % modulus) modulus threshold
    positive (Nat.mod_lt _ positive) thresholdWithin]
  omega

/-- A modular-window hit is the difference of two shifted quotient levels.
Writing the identity additively avoids truncated subtraction on naturals. -/
theorem window_indicator (numerator modulus lower upper : Nat)
    (positive : 0 < modulus) (ordered : lower ≤ upper)
    (upperWithin : upper ≤ modulus) :
    (if lower ≤ numerator % modulus ∧ numerator % modulus < upper then 1 else 0) +
        (numerator + modulus - upper) / modulus =
      (numerator + modulus - lower) / modulus := by
  have lowerWithin : lower ≤ modulus := ordered.trans upperWithin
  rw [shifted_quotient numerator modulus lower positive lowerWithin,
    shifted_quotient numerator modulus upper positive upperWithin]
  by_cases passedLower : lower ≤ numerator % modulus
  · by_cases passedUpper : upper ≤ numerator % modulus
    · have above : ¬ numerator % modulus < upper := by omega
      simp [passedLower, passedUpper, above]
    · have below : numerator % modulus < upper := by omega
      simp [passedLower, passedUpper, below]
      omega
  · have notUpper : ¬ upper ≤ numerator % modulus := by omega
    simp [passedLower, notUpper]

def windowHits (start length multiplier modulus lower upper : Nat) : Nat :=
  ∑ offset ∈ Finset.range length,
    if lower ≤ (multiplier * (start + offset)) % modulus ∧
        (multiplier * (start + offset)) % modulus < upper then 1 else 0

def shiftedFloorSum (start length multiplier modulus threshold : Nat) : Nat :=
  ∑ offset ∈ Finset.range length,
    (multiplier * (start + offset) + modulus - threshold) / modulus

/-- Count every candidate in an arbitrary interval whose multiplied residue
falls in a half-open window, using two floor sums of equal length. The formula
does not enumerate quotient positions. -/
theorem window_hits_floor_identity (start length multiplier modulus lower upper : Nat)
    (positive : 0 < modulus) (ordered : lower ≤ upper)
    (upperWithin : upper ≤ modulus) :
    windowHits start length multiplier modulus lower upper +
        shiftedFloorSum start length multiplier modulus upper =
      shiftedFloorSum start length multiplier modulus lower := by
  unfold windowHits shiftedFloorSum
  rw [← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro offset _
  exact window_indicator (multiplier * (start + offset)) modulus lower upper
    positive ordered upperWithin

/-- Put the interval start into the floor-sum offset. This is the ordinary
four-parameter floor sum required by a quotient/remainder evaluator. -/
theorem shifted_floor_sum_standard (start length multiplier modulus threshold : Nat)
    (thresholdWithin : threshold ≤ modulus) :
    shiftedFloorSum start length multiplier modulus threshold =
      ∑ offset ∈ Finset.range length,
        (multiplier * offset +
          (multiplier * start + modulus - threshold)) / modulus := by
  unfold shiftedFloorSum
  apply Finset.sum_congr rfl
  intro offset _
  congr 1
  rw [Nat.mul_add]
  omega

def floorSum (length modulus slope offset : Nat) : Nat :=
  ∑ index ∈ Finset.range length, (slope * index + offset) / modulus

/-- Euclidean normalization of one floor-sum term. The remaining slope and
offset are both strict residues, so this is the first reduction of an
efficient floor-sum evaluator. -/
theorem floor_summand_normalize (index modulus slope offset : Nat)
    (positive : 0 < modulus) :
    (slope * index + offset) / modulus =
      (slope / modulus) * index + offset / modulus +
        ((slope % modulus) * index + offset % modulus) / modulus := by
  have slopeDivision := Nat.mod_add_div slope modulus
  have offsetDivision := Nat.mod_add_div offset modulus
  have rearrange : slope * index + offset =
      ((slope % modulus) * index + offset % modulus) +
        modulus * ((slope / modulus) * index + offset / modulus) := by
    conv_lhs => rw [← slopeDivision, ← offsetDivision]
    ring
  rw [rearrange, Nat.mul_comm modulus ((slope / modulus) * index + offset / modulus),
    Nat.add_mul_div_right _ _ positive]
  omega

/-- Summing the normalization separates the quotient contributions from a
floor sum with reduced slope and offset. -/
theorem floor_sum_normalize (length modulus slope offset : Nat)
    (positive : 0 < modulus) :
    floorSum length modulus slope offset =
      (slope / modulus) * (∑ index ∈ Finset.range length, index) +
        (offset / modulus) * length +
          floorSum length modulus (slope % modulus) (offset % modulus) := by
  unfold floorSum
  calc
    (∑ index ∈ Finset.range length, (slope * index + offset) / modulus) =
        ∑ index ∈ Finset.range length,
          ((slope / modulus) * index + offset / modulus +
            ((slope % modulus) * index + offset % modulus) / modulus) := by
              apply Finset.sum_congr rfl
              intro index _
              exact floor_summand_normalize index modulus slope offset positive
    _ = _ := by
      have constMul :
          (∑ index ∈ Finset.range length, (slope / modulus) * index) =
            (slope / modulus) * (∑ index ∈ Finset.range length, index) := by
        calc
          _ = ∑ index ∈ Finset.range length, index * (slope / modulus) := by
            apply Finset.sum_congr rfl
            intro index _
            ac_rfl
          _ = (∑ index ∈ Finset.range length, index) *
              (slope / modulus) := by rw [Finset.sum_mul]
          _ = _ := by ac_rfl
      simp only [Finset.sum_add_distrib, Finset.sum_const,
        Finset.card_range, nsmul_eq_mul, constMul]
      simp [Nat.add_comm, Nat.add_assoc, Nat.mul_comm]

end Cryptopals.PaddingWindowFloorCount47
