import Std

set_option autoImplicit false

namespace Cryptopals.PaddingIntervals

abbrev Interval := Int × Int
def Contains (interval : Interval) (message : Int) : Prop := interval.1 ≤ message ∧ message ≤ interval.2
def PrefixAccepted (message modulus b : Int) : Prop := 2 * b ≤ message % modulus ∧ message % modulus < 3 * b
def ceilDiv (numerator denominator : Int) := -((-numerator) / denominator)
def refineRange (interval : Interval) (multiplier quotient modulus b : Int) : Interval :=
  (max interval.1 (ceilDiv (2 * b + quotient * modulus) multiplier),
   min interval.2 ((3 * b - 1 + quotient * modulus) / multiplier))

theorem leading_bytes_interval (value b : Int) (positive : 0 < b) :
    value / b = 2 ↔ 2 * b ≤ value ∧ value < 3 * b := by
  rw [Int.ediv_eq_iff_of_pos positive]
  omega

theorem ceiling_division (numerator denominator value : Int) (positive : 0 < denominator) :
    ceilDiv numerator denominator ≤ value ↔ numerator ≤ value * denominator := by
  unfold ceilDiv
  have relation : -((-numerator) / denominator) ≤ value ↔ -value ≤ (-numerator) / denominator := by omega
  rw [relation, Int.le_ediv_iff_mul_le positive, Int.neg_mul]
  omega

theorem refinement_exact (interval : Interval) (multiplier quotient modulus b message : Int)
    (positive : 0 < multiplier) :
    Contains (refineRange interval multiplier quotient modulus b) message ↔
      Contains interval message ∧ 2 * b ≤ message * multiplier - quotient * modulus ∧
      message * multiplier - quotient * modulus < 3 * b := by
  have lower := ceiling_division (2 * b + quotient * modulus) multiplier message positive
  have upper := Int.le_ediv_iff_mul_le (a := message) (b := 3 * b - 1 + quotient * modulus) positive
  simp only [Contains, refineRange, Int.max_def, Int.min_def]
  split <;> split <;> omega

theorem refinement_preserves (interval : Interval) (multiplier quotient modulus b message : Int)
    (positive : 0 < multiplier) (inside : Contains interval message)
    (accepted : 2 * b ≤ message * multiplier - quotient * modulus ∧
      message * multiplier - quotient * modulus < 3 * b) :
    Contains (refineRange interval multiplier quotient modulus b) message :=
  (refinement_exact _ _ _ _ _ _ positive).mpr ⟨inside, accepted⟩

theorem refinement_subset (interval : Interval) (multiplier quotient modulus b message : Int)
    (positive : 0 < multiplier) (inside : Contains (refineRange interval multiplier quotient modulus b) message) :
    Contains interval message := (refinement_exact _ _ _ _ _ _ positive).mp inside |>.1

theorem quotient_bounds (interval : Interval) (multiplier quotient modulus b message : Int)
    (positive : 0 < multiplier) (modulusPositive : 0 < modulus)
    (inside : Contains interval message)
    (accepted : 2 * b ≤ message * multiplier - quotient * modulus ∧
      message * multiplier - quotient * modulus < 3 * b) :
    ceilDiv (interval.1 * multiplier - (3 * b - 1)) modulus ≤ quotient ∧
      quotient ≤ (interval.2 * multiplier - 2 * b) / modulus := by
  have lower := Int.mul_le_mul_of_nonneg_right inside.1 (by omega : 0 ≤ multiplier)
  have upper := Int.mul_le_mul_of_nonneg_right inside.2 (by omega : 0 ≤ multiplier)
  rw [ceiling_division _ _ _ modulusPositive, Int.le_ediv_iff_mul_le modulusPositive]
  omega

theorem bounded_multiplier_search (interval : Interval) (multiplier quotient modulus b message : Int)
    (multiplierPositive : 0 < multiplier) (lowerPositive : 0 < interval.1)
    (inside : Contains interval message)
    (accepted : 2 * b ≤ message * multiplier - quotient * modulus ∧
      message * multiplier - quotient * modulus < 3 * b) :
    ceilDiv (2 * b + quotient * modulus) interval.2 ≤ multiplier ∧
      multiplier ≤ (3 * b - 1 + quotient * modulus) / interval.1 := by
  have lower := Int.mul_le_mul_of_nonneg_right inside.1 (by omega : 0 ≤ multiplier)
  have upper := Int.mul_le_mul_of_nonneg_right inside.2 (by omega : 0 ≤ multiplier)
  have upperPositive : 0 < interval.2 := by unfold Contains at inside; omega
  rw [ceiling_division _ _ _ upperPositive, Int.le_ediv_iff_mul_le lowerPositive]
  rw [Int.mul_comm multiplier interval.2, Int.mul_comm multiplier interval.1]
  omega

theorem euclidean_quotient_witness (message multiplier modulus b : Int)
    (accepted : PrefixAccepted (message * multiplier) modulus b) :
    2 * b ≤ message * multiplier - ((message * multiplier) / modulus) * modulus ∧
      message * multiplier - ((message * multiplier) / modulus) * modulus < 3 * b := by
  have decomposition := Int.mul_ediv_add_emod (message * multiplier) modulus
  unfold PrefixAccepted at accepted
  rw [Int.mul_comm modulus] at decomposition
  omega

theorem prefix_interval (message modulus b : Int) (range : 0 ≤ message ∧ message < modulus) :
    PrefixAccepted message modulus b ↔ Contains (2 * b, 3 * b - 1) message := by
  unfold PrefixAccepted Contains
  rw [Int.emod_eq_of_lt range.1 range.2]
  omega

theorem singleton_recovers (value message : Int) (inside : Contains (value, value) message) :
    message = value := by unfold Contains at inside; omega

end Cryptopals.PaddingIntervals
