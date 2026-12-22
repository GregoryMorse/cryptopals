import GHashFraming

set_option autoImplicit false
set_option Elab.async false

/-! A finite block sequence determines a polynomial with zero constant
coefficient. Concatenation shifts only the front. Coefficients recover the
blocks at a fixed length, and leading zeros account for the ambiguity when
lengths vary. -/
namespace Cryptopals.BlockPolynomialComposition

open Polynomial
open GHashFraming (blockPolynomial coefficient_above coefficient_at constant_coefficient)

variable {R : Type*} [CommSemiring R]

theorem polynomial_append (front back : List R) :
    blockPolynomial (front ++ back) =
      blockPolynomial front * X ^ back.length + blockPolynomial back := by
  induction front with
  | nil => simp [blockPolynomial]
  | cons first tail ih =>
      simp only [List.cons_append, blockPolynomial, List.length_append, ih, add_mul]
      have exponent : tail.length + back.length + 1 = tail.length + 1 + back.length := by omega
      rw [exponent, pow_add, ← mul_assoc, add_assoc]

theorem append_coeff_suffix (front back : List R) (degree : Nat) (within : degree ≤ back.length) :
    (blockPolynomial (front ++ back)).coeff degree = (blockPolynomial back).coeff degree := by
  rw [polynomial_append, coeff_add, coeff_mul_X_pow']
  by_cases atBoundary : back.length ≤ degree
  · have same : degree = back.length := Nat.le_antisymm within atBoundary
    simp only [same, le_refl, ite_true, Nat.sub_self, constant_coefficient, zero_add]
  · simp only [atBoundary, ite_false, zero_add]

theorem append_coeff_prefix (front back : List R) (degree : Nat) (positive : 0 < degree) :
    (blockPolynomial (front ++ back)).coeff (degree + back.length) =
      (blockPolynomial front).coeff degree := by
  rw [polynomial_append, coeff_add, coeff_mul_X_pow, coefficient_above back _ (by omega), add_zero]

theorem polynomial_append_eq_iff (front back otherPrefix otherSuffix : List R)
    (sameWidth : back.length = otherSuffix.length) :
    blockPolynomial (front ++ back) = blockPolynomial (otherPrefix ++ otherSuffix) ↔
      blockPolynomial front = blockPolynomial otherPrefix ∧
        blockPolynomial back = blockPolynomial otherSuffix := by
  constructor
  · intro equal
    constructor
    · ext degree
      by_cases zero : degree = 0
      · simp only [zero, constant_coefficient]
      · have positive : 0 < degree := Nat.pos_of_ne_zero zero
        rw [← append_coeff_prefix front back _ positive, equal, sameWidth,
          append_coeff_prefix otherPrefix otherSuffix _ positive]
    · ext degree
      by_cases within : degree ≤ back.length
      · have otherWithin : degree ≤ otherSuffix.length := sameWidth ▸ within
        rw [← append_coeff_suffix front back _ within, equal,
          append_coeff_suffix otherPrefix otherSuffix _ otherWithin]
      · have above : back.length < degree := Nat.lt_of_not_ge within
        have otherAbove : otherSuffix.length < degree := sameWidth ▸ above
        rw [coefficient_above back _ above, coefficient_above otherSuffix _ otherAbove]
  · rintro ⟨prefixEqual, suffixEqual⟩
    rw [polynomial_append, polynomial_append, prefixEqual, suffixEqual, sameWidth]

theorem blocks_eq_of_polynomial_eq (left right : List R) (sameWidth : left.length = right.length)
    (equal : blockPolynomial left = blockPolynomial right) : left = right := by
  apply List.ext_getElem sameWidth
  intro index leftWithin rightWithin
  rw [← coefficient_at left index leftWithin, ← coefficient_at right index rightWithin, equal, sameWidth]

theorem degree_le_block_count (blocks : List R) :
    (blockPolynomial blocks).natDegree ≤ blocks.length :=
  natDegree_le_iff_coeff_eq_zero.mpr (coefficient_above blocks)

theorem degree_of_nonzero_head (first : R) (rest : List R) (nonzero : first ≠ 0) :
    (blockPolynomial (first :: rest)).natDegree = rest.length + 1 := by
  apply Nat.le_antisymm (degree_le_block_count _) (le_natDegree_of_ne_zero ?_)
  have peak := coefficient_at (first :: rest) 0 (by simp)
  simpa only [Nat.sub_zero, List.length_cons, List.getElem_cons_zero, peak] using nonzero

def trimLeadingZeros [DecidableEq R] (blocks : List R) : List R :=
  blocks.dropWhile fun block => decide (block = 0)

theorem trim_preserves_polynomial [DecidableEq R] (blocks : List R) :
    blockPolynomial (trimLeadingZeros blocks) = blockPolynomial blocks := by
  induction blocks with
  | nil => rfl
  | cons first rest ih =>
      by_cases zero : first = 0
      · subst first
        simpa [trimLeadingZeros, blockPolynomial] using ih
      · simp [trimLeadingZeros, zero]

private theorem trimmed_head_ne_zero [DecidableEq R] (blocks : List R) :
    (trimLeadingZeros blocks).head? ≠ some 0 := by
  induction blocks with
  | nil => simp [trimLeadingZeros]
  | cons first rest ih =>
      by_cases zero : first = 0
      · subst first
        simpa [trimLeadingZeros] using ih
      · simp [trimLeadingZeros, zero]

theorem degree_eq_trimmed_length [DecidableEq R] (blocks : List R) :
    (blockPolynomial blocks).natDegree = (trimLeadingZeros blocks).length := by
  have headNonzero := trimmed_head_ne_zero blocks
  rw [← trim_preserves_polynomial blocks]
  cases shape : trimLeadingZeros blocks with
  | nil => simp [blockPolynomial]
  | cons first rest =>
      apply degree_of_nonzero_head
      simpa only [shape, List.head?_cons, Option.some.injEq] using headNonzero

theorem polynomial_eq_iff_trim_eq [DecidableEq R] (left right : List R) :
    blockPolynomial left = blockPolynomial right ↔ trimLeadingZeros left = trimLeadingZeros right := by
  constructor
  · intro equal
    apply blocks_eq_of_polynomial_eq
    · rw [← degree_eq_trimmed_length, ← degree_eq_trimmed_length, equal]
    · rw [trim_preserves_polynomial, trim_preserves_polynomial, equal]
  · intro same
    rw [← trim_preserves_polynomial left, ← trim_preserves_polynomial right, same]

end Cryptopals.BlockPolynomialComposition
