import SchoofNewtonInverse
import SchoofTorsionRing
import SchoofKaratsuba
import Mathlib.Algebra.Polynomial.Reverse
import Mathlib.Data.List.DropRight

/-! The low-first list operations in the hosts' Newton reciprocal loop
denote exactly the polynomial truncations proved in
`SchoofNewtonInverse`. -/

namespace Cryptopals.SchoofNewtonListBridge

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofNewtonInverse

variable {R : Type*} [CommRing R] [Nontrivial R] [DecidableEq R]

theorem take_eq_truncate (values : List R) (width : ℕ) :
    fromCoefficients (values.take width) =
      truncate width (fromCoefficients values) := by
  classical
  rw [fromCoefficients_take, truncate_eq_lowCoefficients]
  apply Polynomial.ext
  intro index
  by_cases low : index < width
  · simp [lowCoefficients, ofFn_coeff_eq_val_of_lt _ low]
  · have high : width ≤ index := by omega
    simp [lowCoefficients, ofFn_coeff_eq_zero_of_ge _ high]

theorem multiply_take_eq_truncated_product
    (left right : List R) (width : ℕ) :
    fromCoefficients ((multiplyCoefficientLists left right).take width) =
      truncate width (fromCoefficients left * fromCoefficients right) := by
  rw [take_eq_truncate, fromCoefficients_multiplyCoefficientLists]

theorem early_take_multiply_eq_truncated_product
    (left right : List R) (width : ℕ) :
    fromCoefficients
      ((multiplyCoefficientLists (left.take width) right).take width) =
      truncate width (fromCoefficients left * fromCoefficients right) := by
  rw [multiply_take_eq_truncated_product, take_eq_truncate,
    truncate_left_factor]

/- Reversing a low-first coefficient array is the fixed-width polynomial
   reflection used by the reciprocal quotient, including leading zeros. -/
omit [Nontrivial R] [DecidableEq R] in
theorem reverse_eq_reflect (values : List R) (nonempty : 0 < values.length) :
    fromCoefficients values.reverse =
      (fromCoefficients values).reflect (values.length - 1) := by
  classical
  apply Polynomial.ext
  intro index
  by_cases within : index < values.length
  · rw [fromCoefficients_coeff_in_range _ _ (by simpa using within),
      coeff_reflect, revAt_le (by omega : index ≤ values.length - 1),
      fromCoefficients_coeff_in_range _ _ (by omega)]
    rw [List.get_eq_getElem, List.get_eq_getElem, List.getElem_reverse]
  · have outside : values.length ≤ index := by omega
    rw [fromCoefficients_coeff_outside _ _ (by simpa using outside),
      coeff_reflect]
    have high : values.length - 1 < index := by omega
    rw [revAt_eq_self_of_lt high]
    exact (fromCoefficients_coeff_outside _ _ outside).symm

/-- The hosts' reversed high-source slice is precisely the low prefix of
    the fixed-width reflection. -/
theorem reversed_high_eq_reflected_prefix
    (values : List R) (width : ℕ) (nonempty : 0 < values.length) :
    fromCoefficients ((values.rtake width).reverse) =
      truncate width
        ((fromCoefficients values).reflect (values.length - 1)) := by
  rw [List.rtake_eq_reverse_take_reverse, List.reverse_reverse,
    take_eq_truncate, reverse_eq_reflect values nonempty]

/-- The source-shaped `reverse(takeLast(values, width))` convolution yields
    the low cells of the reflected-source/reciprocal product. -/
theorem reversed_high_product_eq_reflected_product
    (values inverse : List R) (width : ℕ)
    (nonempty : 0 < values.length) :
    fromCoefficients
        ((multiplyCoefficientLists ((values.rtake width).reverse) inverse).take width) =
      truncate width
        ((fromCoefficients values).reflect (values.length - 1) *
          fromCoefficients inverse) := by
  rw [multiply_take_eq_truncated_product,
    reversed_high_eq_reflected_prefix values width nonempty,
    truncate_left_factor]

omit [Nontrivial R] [DecidableEq R] in
theorem add_coefficient_lists_length (left right : List R) :
    (addCoefficientLists left right).length =
      max left.length right.length := by
  induction left generalizing right with
  | nil => simp [addCoefficientLists]
  | cons head tail ih =>
      cases right with
      | nil => simp [addCoefficientLists]
      | cons first rest =>
          simp [addCoefficientLists, ih]

omit [Nontrivial R] [DecidableEq R] in
theorem multiply_coefficient_lists_length_at_least_left
    (left right : List R) :
    left.length ≤ (multiplyCoefficientLists left right).length := by
  induction left with
  | nil => simp [multiplyCoefficientLists]
  | cons head tail ih =>
      simp only [multiplyCoefficientLists, add_coefficient_lists_length,
        List.length_cons]
      omega

omit [Nontrivial R] [DecidableEq R] in
theorem reversed_high_product_has_width
    (values inverse : List R) (width : ℕ)
    (within : width ≤ values.length) :
    ((multiplyCoefficientLists
      ((values.rtake width).reverse) inverse).take width).length = width := by
  have sliceLength : ((values.rtake width).reverse).length = width := by
    rw [List.rtake_eq_reverse_take_reverse]
    simp [List.length_take, Nat.min_eq_left within]
  have productLength := multiply_coefficient_lists_length_at_least_left
    ((values.rtake width).reverse) inverse
  simp only [List.length_take]
  omega

/-- C# pads a normalized convolution with zeros after truncation; Python's
    exact convolution already has sufficient length. Both denote truncation. -/
def paddedTake (width : ℕ) (values : List R) : List R :=
  values.take width ++ List.replicate (width - values.length) 0

omit [Nontrivial R] [DecidableEq R] in
theorem paddedTake_length (width : ℕ) (values : List R) :
    (paddedTake width values).length = width := by
  simp [paddedTake, List.length_take]
  omega

theorem fromCoefficients_paddedTake (width : ℕ) (values : List R) :
    fromCoefficients (paddedTake width values) =
      truncate width (fromCoefficients values) := by
  rw [paddedTake, Cryptopals.SchoofKaratsuba.fromCoefficients_append]
  simp [Cryptopals.SchoofKaratsuba.fromCoefficients_zeros,
    take_eq_truncate]

/-- The low-first correction vector contains `2 - a*inverse` modulo the
    requested prefix, with the source loop's intermediate truncation. -/
def listNewtonCorrection (a inverse : List R) (width : ℕ) : List R :=
  let product := multiplyCoefficientLists (a.take width) inverse
  paddedTake width (addCoefficientLists [2] (product.map (-·)))

/-- One source-shaped list Newton update, retaining exactly `width` cells. -/
def listNewtonStep (a inverse : List R) (width : ℕ) : List R :=
  paddedTake width
    (multiplyCoefficientLists inverse (listNewtonCorrection a inverse width))

theorem listNewtonCorrection_denotation
    (a inverse : List R) (width : ℕ) :
    fromCoefficients (listNewtonCorrection a inverse width) =
      truncate width
        (2 - truncate width
          (fromCoefficients a * fromCoefficients inverse)) := by
  simp only [listNewtonCorrection, fromCoefficients_paddedTake,
    fromCoefficients_addCoefficientLists,
    Cryptopals.SchoofKaratsuba.fromCoefficients_neg,
    fromCoefficients_multiplyCoefficientLists, take_eq_truncate]
  simp only [fromCoefficients_cons, fromCoefficients_empty,
    mul_zero, add_zero, sub_eq_add_neg]
  calc
    truncate width
        (2 + -(truncate width (fromCoefficients a) *
          fromCoefficients inverse)) =
      truncate width
        (2 - truncate width
          (truncate width (fromCoefficients a) *
            fromCoefficients inverse)) := by
              change truncate width
                  (2 - (truncate width (fromCoefficients a) *
                    fromCoefficients inverse)) =
                truncate width
                  (2 - truncate width
                    (truncate width (fromCoefficients a) *
                      fromCoefficients inverse))
              exact (truncate_sub_right width 2 _).symm
    _ = truncate width
        (2 - truncate width
          (fromCoefficients a * fromCoefficients inverse)) := by
          rw [truncate_left_factor]

theorem listNewtonStep_denotation
    (a inverse : List R) (width : ℕ) :
    fromCoefficients (listNewtonStep a inverse width) =
      sourceUpdate (fromCoefficients a) (fromCoefficients inverse) width := by
  simp only [listNewtonStep, fromCoefficients_paddedTake,
    fromCoefficients_multiplyCoefficientLists,
    listNewtonCorrection_denotation]
  unfold sourceUpdate
  let correction :=
    2 - truncate width (fromCoefficients a * fromCoefficients inverse)
  change truncate width (fromCoefficients inverse * truncate width correction) =
    truncate width (fromCoefficients inverse * correction)
  rw [_root_.mul_comm (fromCoefficients inverse) (truncate width correction),
    truncate_left_factor,
    _root_.mul_comm correction (fromCoefficients inverse)]

/-- The list-state loop has the same width schedule as the hosts: double
    until the requested prefix is reached, allowing a short final step. -/
def listNewtonIterate (a : List R) (target : ℕ) :
    ℕ → (ℕ × List R) → (ℕ × List R)
  | 0, state => state
  | fuel + 1, state =>
      let next := min (2 * state.1) target
      listNewtonIterate a target fuel
        (next, listNewtonStep a state.2 next)

noncomputable def denoteNewtonState (state : ℕ × List R) :
    ℕ × R[X] := (state.1, fromCoefficients state.2)

theorem listNewtonIterate_denotation
    (a : List R) (target fuel : ℕ) (state : ℕ × List R) :
    denoteNewtonState (listNewtonIterate a target fuel state) =
      iterate (fromCoefficients a) target fuel
        (denoteNewtonState state) := by
  induction fuel generalizing state with
  | zero => rfl
  | succ fuel ih =>
      simp only [listNewtonIterate, iterate]
      rw [ih]
      simp [denoteNewtonState, listNewtonStep_denotation]

theorem listNewtonIterate_reciprocal
    (a : List R) (target : ℕ)
    (positive : 0 < target)
    (constantOne : (fromCoefficients a).coeff 0 = 1) :
    X ^ target ∣
      1 - fromCoefficients a *
        fromCoefficients (listNewtonIterate a target target (1, [1])).2 := by
  have denotation := listNewtonIterate_denotation
    a target target (1, [1])
  have inverse : fromCoefficients ([1] : List R) = 1 := by
    simp [fromCoefficients_cons, fromCoefficients_empty]
  have result := reciprocal_complete
    (fromCoefficients a) target positive constantOne
  have denotation2 := congrArg Prod.snd denotation
  change fromCoefficients (listNewtonIterate a target target (1, [1])).2 =
    (iterate (fromCoefficients a) target target
      (1, fromCoefficients ([1] : List R))).2 at denotation2
  rw [inverse] at denotation2
  rw [denotation2]
  exact result

end Cryptopals.SchoofNewtonListBridge
