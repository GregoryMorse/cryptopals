import SchoofNewtonInverse
import SchoofFastReduction
import SchoofNewtonListBridge
import Mathlib.Algebra.Polynomial.Reverse

/-! Correctness of the reversed-reciprocal quotient used for large
Schoof torsion polynomials. The first lemma states the exact low-coefficient
identity; the fixed-width reversal transfers it to the high quotient cells. -/

namespace Cryptopals.SchoofNewtonQuotient

open Polynomial
open Cryptopals.SchoofNewtonInverse

variable {R : Type*} [CommRing R]

theorem reciprocal_cancels_low_cells
    (reversedModulus reversedValue reciprocal : R[X]) (width : ℕ)
    (inverseCorrect : X ^ width ∣ 1 - reversedModulus * reciprocal) :
    truncate width
        (reversedModulus * truncate width (reversedValue * reciprocal)) =
      truncate width reversedValue := by
  obtain ⟨inverseError, inverseEquality⟩ := inverseCorrect
  obtain ⟨truncationError, truncationEquality⟩ :=
    truncate_error width (reversedValue * reciprocal)
  unfold truncate
  apply modByMonic_eq_of_dvd_sub (monic_X.pow width)
  refine ⟨reversedValue * -inverseError -
    reversedModulus * truncationError, ?_⟩
  change 1 - reversedModulus * reciprocal = X ^ width * inverseError
    at inverseEquality
  change reversedValue * reciprocal -
    reversedValue * reciprocal %ₘ X ^ width =
      X ^ width * truncationError at truncationEquality
  calc
    reversedModulus * (reversedValue * reciprocal %ₘ X ^ width) -
        reversedValue =
        -(reversedValue * (1 - reversedModulus * reciprocal)) -
          reversedModulus *
            (reversedValue * reciprocal -
              reversedValue * reciprocal %ₘ X ^ width) := by ring
    _ = X ^ width *
        (reversedValue * -inverseError -
          reversedModulus * truncationError) := by
      rw [inverseEquality, truncationEquality]
      ring

theorem coeff_eq_of_truncate_eq [Nontrivial R]
    (left right : R[X]) (width index : ℕ)
    (same : truncate width left = truncate width right)
    (low : index < width) :
    left.coeff index = right.coeff index := by
  classical
  rw [truncate_eq_lowCoefficients, truncate_eq_lowCoefficients] at same
  have equal := congrArg (fun value : R[X] => value.coeff index) same
  simpa [lowCoefficients, ofFn_coeff_eq_val_of_lt _ low] using equal

noncomputable def fastQuotient (modulus value reciprocal : R[X])
    (width : ℕ) : R[X] :=
  (truncate width
      ((value.reflect (modulus.natDegree + width - 1)) * reciprocal)).reflect
    (width - 1)

theorem fastQuotient_degree_le [Nontrivial R]
    (modulus value reciprocal : R[X]) (width : ℕ) (positive : 0 < width) :
    (fastQuotient modulus value reciprocal width).natDegree ≤ width - 1 := by
  let reversed := truncate width
    ((value.reflect (modulus.natDegree + width - 1)) * reciprocal)
  have short : reversed.natDegree ≤ width - 1 := by
    have := natDegree_truncate_lt width positive
      ((value.reflect (modulus.natDegree + width - 1)) * reciprocal)
    dsimp [reversed]
    omega
  have reflected := natDegree_reflect_le (N := width - 1) (p := reversed)
  change (reversed.reflect (width - 1)).natDegree ≤ width - 1
  omega

/-- The reciprocal quotient cancels every source coefficient at or above
    the monic divisor's degree. This is the high-cell postcondition checked
    independently by both executable reducers. -/
theorem fastQuotient_cancels_high [Nontrivial R]
    (modulus value reciprocal : R[X]) (width : ℕ)
    (positive : 0 < width)
    (inverseCorrect : X ^ width ∣
      1 - modulus.reflect modulus.natDegree * reciprocal)
    (index : ℕ) (high : modulus.natDegree ≤ index)
    (within : index < modulus.natDegree + width) :
    (value - modulus * fastQuotient modulus value reciprocal width).coeff index = 0 := by
  let degree := modulus.natDegree
  let top := degree + width - 1
  let reversedValue := value.reflect top
  let reversedModulus := modulus.reflect degree
  let reversedQuotient := truncate width (reversedValue * reciprocal)
  let quotient := fastQuotient modulus value reciprocal width
  let position := top - index
  have topEq : top = degree + (width - 1) := by dsimp [top]; omega
  have indexTop : index ≤ top := by dsimp [top, degree]; omega
  have positionTop : position ≤ top := by dsimp [position]; omega
  have positionLow : position < width := by
    dsimp [position, top, degree]
    omega
  have quotientBound : quotient.natDegree ≤ width - 1 :=
    fastQuotient_degree_le modulus value reciprocal width positive
  have productReflection :
      (modulus * quotient).reflect top =
        reversedModulus * reversedQuotient := by
    have multiply := reflect_mul modulus quotient
      (show modulus.natDegree ≤ degree by rfl)
      quotientBound
    rw [← topEq] at multiply
    simpa [quotient, reversedModulus, reversedQuotient,
      reversedValue, fastQuotient, top, degree] using multiply
  have reflectedCoefficients :
      (reversedModulus * reversedQuotient).coeff position =
        reversedValue.coeff position := by
    apply coeff_eq_of_truncate_eq _ _ width position
    · exact reciprocal_cancels_low_cells reversedModulus
        reversedValue reciprocal width inverseCorrect
    · exact positionLow
  have sourceReflection : reversedValue.coeff position = value.coeff index := by
    dsimp [reversedValue]
    rw [coeff_reflect, revAt_le positionTop]
    dsimp [position]
    congr 1
    omega
  have productCoefficient :
      (reversedModulus * reversedQuotient).coeff position =
        (modulus * quotient).coeff index := by
    rw [← productReflection, coeff_reflect, revAt_le positionTop]
    dsimp [position]
    congr 1
    omega
  simp only [coeff_sub]
  rw [← sourceReflection, ← productCoefficient]
  exact reflectedCoefficients.symm ▸ sub_self _

theorem fastQuotient_exact_remainder [Nontrivial R]
    (modulus value reciprocal : R[X]) (width : ℕ)
    (positive : 0 < width) (monic : modulus.Monic)
    (sourceBound : value.natDegree ≤ modulus.natDegree + width - 1)
    (inverseCorrect : X ^ width ∣
      1 - modulus.reflect modulus.natDegree * reciprocal) :
    value - modulus * fastQuotient modulus value reciprocal width =
      value %ₘ modulus := by
  let quotient := fastQuotient modulus value reciprocal width
  have quotientBound : quotient.natDegree ≤ width - 1 :=
    fastQuotient_degree_le modulus value reciprocal width positive
  have productBound :
      (modulus * quotient).natDegree ≤ modulus.natDegree + width - 1 := by
    have multiply :
        (modulus * quotient).natDegree ≤
          modulus.natDegree + quotient.natDegree := natDegree_mul_le
    omega
  apply Cryptopals.SchoofFastReduction.remainder_of_high_cells
    modulus value quotient monic
  intro index high
  by_cases within : index < modulus.natDegree + width
  · exact fastQuotient_cancels_high modulus value reciprocal width
      positive inverseCorrect index high within
  · have beyond : modulus.natDegree + width - 1 < index := by omega
    have sourceZero : value.coeff index = 0 :=
      coeff_eq_zero_of_natDegree_lt (lt_of_le_of_lt sourceBound beyond)
    have productZero : (modulus * quotient).coeff index = 0 :=
      coeff_eq_zero_of_natDegree_lt (lt_of_le_of_lt productBound beyond)
    simp only [coeff_sub, sourceZero, productZero, sub_self]

/-- A monic modulus supplies reciprocal constant coefficient one. The
    source-shaped Newton loop therefore makes the reversed quotient exact,
    with no assumed high-cell certificate. -/
theorem newton_fast_reduction_eq_remainder [Nontrivial R]
    (modulus value : R[X]) (width : ℕ)
    (positive : 0 < width) (monic : modulus.Monic)
    (sourceBound : value.natDegree ≤ modulus.natDegree + width - 1) :
    value - modulus * fastQuotient modulus value
      (iterate (modulus.reflect modulus.natDegree)
        width width (1, 1)).2 width = value %ₘ modulus := by
  have constantOne :
      (modulus.reflect modulus.natDegree).coeff 0 = 1 := by
    rw [coeff_reflect, revAt_le (by omega : 0 ≤ modulus.natDegree), Nat.sub_zero]
    exact monic
  have reciprocal := reciprocal_complete
    (modulus.reflect modulus.natDegree) width positive constantOne
  exact fastQuotient_exact_remainder modulus value
    (iterate (modulus.reflect modulus.natDegree)
      width width (1, 1)).2 width positive monic sourceBound reciprocal

/-- The low-first source array, reversed high slice, truncated convolution,
    and final quotient reversal jointly compute the exact remainder. The
    reciprocal prefix is supplied by the already proved Newton loop. -/
theorem list_fast_reduction_eq_remainder [Nontrivial R] [DecidableEq R]
    (modulus : R[X]) (values inverse : List R) (width : ℕ)
    (positive : 0 < width) (monic : modulus.Monic)
    (sourceLength : values.length = modulus.natDegree + width)
    (inverseCorrect : X ^ width ∣
      1 - modulus.reflect modulus.natDegree *
        Cryptopals.SchoofTorsionRing.fromCoefficients inverse) :
    let reversedQuotient :=
      (Cryptopals.SchoofTorsionRing.multiplyCoefficientLists
        ((values.rtake width).reverse) inverse).take width
    Cryptopals.SchoofTorsionRing.fromCoefficients values -
      modulus * Cryptopals.SchoofTorsionRing.fromCoefficients
        reversedQuotient.reverse =
      Cryptopals.SchoofTorsionRing.fromCoefficients values %ₘ modulus := by
  let value := Cryptopals.SchoofTorsionRing.fromCoefficients values
  let reciprocal := Cryptopals.SchoofTorsionRing.fromCoefficients inverse
  let reversedQuotient :=
    (Cryptopals.SchoofTorsionRing.multiplyCoefficientLists
      ((values.rtake width).reverse) inverse).take width
  have productLength : reversedQuotient.length = width :=
    Cryptopals.SchoofNewtonListBridge.reversed_high_product_has_width
      values inverse width (by omega)
  have nonempty : 0 < values.length := by omega
  have quotientNonempty : 0 < reversedQuotient.length := by
    omega
  have quotientDenotation :
      Cryptopals.SchoofTorsionRing.fromCoefficients reversedQuotient.reverse =
        fastQuotient modulus value reciprocal width := by
    rw [Cryptopals.SchoofNewtonListBridge.reverse_eq_reflect
      reversedQuotient quotientNonempty]
    unfold fastQuotient
    rw [productLength]
    have product :=
      Cryptopals.SchoofNewtonListBridge.reversed_high_product_eq_reflected_product
        values inverse width nonempty
    simpa [reversedQuotient, value, reciprocal, sourceLength] using
      congrArg (fun polynomial : R[X] => polynomial.reflect (width - 1)) product
  have sourceBound : value.natDegree ≤ modulus.natDegree + width - 1 := by
    have bound := Cryptopals.SchoofTorsionRing.fromCoefficients_natDegree_lt_length
      values (by omega : 1 ≤ values.length)
    dsimp [value]
    omega
  change value - modulus *
      Cryptopals.SchoofTorsionRing.fromCoefficients reversedQuotient.reverse =
      value %ₘ modulus
  rw [quotientDenotation]
  exact fastQuotient_exact_remainder modulus value reciprocal width
    positive monic sourceBound inverseCorrect

/-- The same result for a product routine that may trim trailing zeros.
    Padding the low prefix models the C# quotient array exactly and is
    harmless for Python's untrimmed convolution. -/
theorem padded_list_fast_reduction_eq_remainder
    [Nontrivial R] [DecidableEq R]
    (modulus : R[X]) (values inverse product : List R) (width : ℕ)
    (positive : 0 < width) (monic : modulus.Monic)
    (sourceLength : values.length = modulus.natDegree + width)
    (productCorrect :
      Cryptopals.SchoofTorsionRing.fromCoefficients product =
        Cryptopals.SchoofTorsionRing.fromCoefficients
          ((values.rtake width).reverse) *
        Cryptopals.SchoofTorsionRing.fromCoefficients inverse)
    (inverseCorrect : X ^ width ∣
      1 - modulus.reflect modulus.natDegree *
        Cryptopals.SchoofTorsionRing.fromCoefficients inverse) :
    let reversedQuotient :=
      Cryptopals.SchoofNewtonListBridge.paddedTake width product
    Cryptopals.SchoofTorsionRing.fromCoefficients values -
      modulus * Cryptopals.SchoofTorsionRing.fromCoefficients
        reversedQuotient.reverse =
      Cryptopals.SchoofTorsionRing.fromCoefficients values %ₘ modulus := by
  let value := Cryptopals.SchoofTorsionRing.fromCoefficients values
  let reciprocal := Cryptopals.SchoofTorsionRing.fromCoefficients inverse
  let reversedQuotient :=
    Cryptopals.SchoofNewtonListBridge.paddedTake width product
  have nonempty : 0 < values.length := by omega
  have quotientLength : reversedQuotient.length = width :=
    Cryptopals.SchoofNewtonListBridge.paddedTake_length width product
  have quotientNonempty : 0 < reversedQuotient.length := by omega
  have quotientDenotation :
      Cryptopals.SchoofTorsionRing.fromCoefficients reversedQuotient.reverse =
        fastQuotient modulus value reciprocal width := by
    rw [Cryptopals.SchoofNewtonListBridge.reverse_eq_reflect
      reversedQuotient quotientNonempty]
    unfold fastQuotient
    rw [quotientLength,
      Cryptopals.SchoofNewtonListBridge.fromCoefficients_paddedTake,
      productCorrect,
      Cryptopals.SchoofNewtonListBridge.reversed_high_eq_reflected_prefix
        values width nonempty,
      Cryptopals.SchoofNewtonInverse.truncate_left_factor]
    simp [value, reciprocal, sourceLength]
  have sourceBound : value.natDegree ≤ modulus.natDegree + width - 1 := by
    have bound := Cryptopals.SchoofTorsionRing.fromCoefficients_natDegree_lt_length
      values (by omega : 1 ≤ values.length)
    dsimp [value]
    omega
  change value - modulus *
      Cryptopals.SchoofTorsionRing.fromCoefficients reversedQuotient.reverse =
      value %ₘ modulus
  rw [quotientDenotation]
  exact fastQuotient_exact_remainder modulus value reciprocal width
    positive monic sourceBound inverseCorrect

/-- A fully list-shaped accelerated reduction: reverse the monic modulus,
    grow its reciprocal by the source-shaped Newton loop, take the reversed
    high source slice, convolve, and reverse the quotient. -/
theorem list_newton_fast_reduction_eq_remainder
    [Nontrivial R] [DecidableEq R]
    (modulus : R[X]) (modulusValues values : List R) (width : ℕ)
    (positive : 0 < width) (monic : modulus.Monic)
    (modulusLength : modulusValues.length = modulus.natDegree + 1)
    (modulusDenotation :
      Cryptopals.SchoofTorsionRing.fromCoefficients modulusValues = modulus)
    (sourceLength : values.length = modulus.natDegree + width) :
    let reversedModulus := modulusValues.reverse
    let inverse :=
      (Cryptopals.SchoofNewtonListBridge.listNewtonIterate
        reversedModulus width width (1, [1])).2
    let reversedQuotient :=
      (Cryptopals.SchoofTorsionRing.multiplyCoefficientLists
        ((values.rtake width).reverse) inverse).take width
    Cryptopals.SchoofTorsionRing.fromCoefficients values -
      modulus * Cryptopals.SchoofTorsionRing.fromCoefficients
        reversedQuotient.reverse =
      Cryptopals.SchoofTorsionRing.fromCoefficients values %ₘ modulus := by
  let reversedModulus := modulusValues.reverse
  let inverse :=
    (Cryptopals.SchoofNewtonListBridge.listNewtonIterate
      reversedModulus width width (1, [1])).2
  have modulusNonempty : 0 < modulusValues.length := by omega
  have reversedDenotation :
      Cryptopals.SchoofTorsionRing.fromCoefficients reversedModulus =
        modulus.reflect modulus.natDegree := by
    dsimp [reversedModulus]
    rw [
      Cryptopals.SchoofNewtonListBridge.reverse_eq_reflect
        modulusValues modulusNonempty,
      modulusLength, Nat.add_sub_cancel_right, modulusDenotation]
  have constantOne :
      (Cryptopals.SchoofTorsionRing.fromCoefficients reversedModulus).coeff 0 = 1 := by
    rw [reversedDenotation, coeff_reflect,
      revAt_le (by omega : 0 ≤ modulus.natDegree), Nat.sub_zero]
    exact monic
  have inverseCorrect : X ^ width ∣
      1 - modulus.reflect modulus.natDegree *
        Cryptopals.SchoofTorsionRing.fromCoefficients inverse := by
    rw [← reversedDenotation]
    exact Cryptopals.SchoofNewtonListBridge.listNewtonIterate_reciprocal
      reversedModulus width positive constantOne
  exact list_fast_reduction_eq_remainder modulus values inverse width
    positive monic sourceLength inverseCorrect

end Cryptopals.SchoofNewtonQuotient
