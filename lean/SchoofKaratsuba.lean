import SchoofIntBridge
import Mathlib.Tactic.Ring

/-! The algebraic recombination used by the Python and C# large-array
    polynomial multipliers. Both hosts retain quadratic schoolbook
    multiplication below the threshold and for unbalanced operands. -/
namespace Cryptopals.SchoofKaratsuba

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge

/-- The three products `low`, `high`, and `sum` reconstruct the ordinary
    product in any commutative ring, including rings with zero divisors. -/
theorem recombine {R : Type*} [CommRing R]
    (a₀ a₁ b₀ b₁ x : R) :
    (a₀ + x * a₁) * (b₀ + x * b₁) =
      a₀ * b₀ +
      x * ((a₀ + a₁) * (b₀ + b₁) - a₀ * b₀ - a₁ * b₁) +
      (x * x) * (a₁ * b₁) := by
  ring

/-- The source array offsets are `0`, `split`, and `2*split`. At the
    polynomial level those are multiplication by `1`, `X^split`, and
    `X^(2*split)` respectively. -/
theorem polynomial_recombine {R : Type*} [CommRing R]
    (a₀ a₁ b₀ b₁ : R[X]) (split : ℕ) :
    (a₀ + X ^ split * a₁) * (b₀ + X ^ split * b₁) =
      a₀ * b₀ +
      X ^ split * ((a₀ + a₁) * (b₀ + b₁) - a₀ * b₀ - a₁ * b₁) +
      X ^ (2 * split) * (a₁ * b₁) := by
  simpa only [two_mul, pow_add] using
    (recombine a₀ a₁ b₀ b₁ (X ^ split))

/-- Low-first coefficient arrays split at an offset exactly as the hosts'
    `take` and `drop` slices do. -/
theorem fromCoefficients_append {R : Type*} [CommRing R]
    (low high : List R) :
    fromCoefficients (low ++ high) =
      fromCoefficients low + X ^ low.length * fromCoefficients high := by
  induction low with
  | nil => simp [fromCoefficients_empty]
  | cons head tail ih =>
      rw [List.cons_append, fromCoefficients_cons,
        fromCoefficients_cons, ih]
      simp only [List.length_cons, pow_succ]
      ring

/-- The three recursively computed products reconstruct multiplication of
    the original low-first arrays. This is the algebraic source invariant
    behind both host Karatsuba loops. -/
theorem split_arrays_recombine {R : Type*} [CommRing R]
    (a₀ a₁ b₀ b₁ : List R) (split : ℕ)
    (ha : a₀.length = split) (hb : b₀.length = split) :
    fromCoefficients (a₀ ++ a₁) * fromCoefficients (b₀ ++ b₁) =
      fromCoefficients a₀ * fromCoefficients b₀ +
      X ^ split *
        ((fromCoefficients a₀ + fromCoefficients a₁) *
            (fromCoefficients b₀ + fromCoefficients b₁) -
          fromCoefficients a₀ * fromCoefficients b₀ -
          fromCoefficients a₁ * fromCoefficients b₁) +
      X ^ (2 * split) *
        (fromCoefficients a₁ * fromCoefficients b₁) := by
  rw [fromCoefficients_append, fromCoefficients_append, ha, hb]
  exact polynomial_recombine
    (fromCoefficients a₀) (fromCoefficients a₁)
    (fromCoefficients b₀) (fromCoefficients b₁) split

/-- Signed middle products use the same coefficient-wise subtraction as
    the integer host arrays. -/
def subtractCoefficients {R : Type*} [CommRing R]
    (left right : List R) : List R :=
  addCoefficientLists left (right.map (-·))

theorem fromCoefficients_neg {R : Type*} [CommRing R]
    (values : List R) :
    fromCoefficients (values.map (-·)) = -fromCoefficients values := by
  induction values with
  | nil => simp [fromCoefficients_empty]
  | cons head tail ih =>
      simp only [List.map_cons, fromCoefficients_cons, ih, map_neg]
      ring

theorem fromCoefficients_subtract {R : Type*} [CommRing R]
    (left right : List R) :
    fromCoefficients (subtractCoefficients left right) =
      fromCoefficients left - fromCoefficients right := by
  simp [subtractCoefficients, fromCoefficients_addCoefficientLists,
    fromCoefficients_neg, sub_eq_add_neg]

theorem fromCoefficients_zeros {R : Type*} [CommRing R]
    (count : ℕ) :
    fromCoefficients (List.replicate count (0 : R)) = 0 := by
  induction count with
  | zero => simp [fromCoefficients_empty]
  | succ count ih =>
      simp [List.replicate, fromCoefficients_cons, ih]

theorem fromCoefficients_shift {R : Type*} [CommRing R]
    (count : ℕ) (values : List R) :
    fromCoefficients (List.replicate count 0 ++ values) =
      X ^ count * fromCoefficients values := by
  rw [fromCoefficients_append, fromCoefficients_zeros]
  simp

/-- List-level version of the three array writes at offsets `0`, `split`,
    and `2*split`. A padding zero coefficient is retained when needed. -/
def combineProducts {R : Type*} [CommRing R]
    (split : ℕ) (low sum high : List R) : List R :=
  addCoefficientLists low <|
    addCoefficientLists
      (List.replicate split 0 ++
        subtractCoefficients (subtractCoefficients sum low) high)
      (List.replicate (2 * split) 0 ++ high)

theorem fromCoefficients_combineProducts {R : Type*} [CommRing R]
    (split : ℕ) (low sum high : List R) :
    fromCoefficients (combineProducts split low sum high) =
      fromCoefficients low +
      X ^ split *
        (fromCoefficients sum - fromCoefficients low -
          fromCoefficients high) +
      X ^ (2 * split) * fromCoefficients high := by
  simp only [combineProducts, fromCoefficients_addCoefficientLists,
    fromCoefficients_shift, fromCoefficients_subtract]
  ring

/-- Fuel-bounded version of the hosts' balanced-array Karatsuba recursion.
    Fuel exhaustion falls back to the already verified schoolbook route, so
    every fuel value has the same polynomial denotation. -/
def karatsubaFuel {R : Type*} [CommRing R] :
    ℕ → List R → List R → List R
  | 0, left, right => multiplyCoefficientLists left right
  | fuel + 1, left, right =>
      if left = [] ∨ right = [] then []
      else if min left.length right.length < 64 ∨
          max left.length right.length >
            2 * min left.length right.length then
        multiplyCoefficientLists left right
      else
        let split := max left.length right.length / 2
        let leftLow := left.take split
        let leftHigh := left.drop split
        let rightLow := right.take split
        let rightHigh := right.drop split
        let low := karatsubaFuel fuel leftLow rightLow
        let high := karatsubaFuel fuel leftHigh rightHigh
        let sum := karatsubaFuel fuel
          (addCoefficientLists leftLow leftHigh)
          (addCoefficientLists rightLow rightHigh)
        combineProducts split low sum high

theorem karatsubaFuel_correct {R : Type*} [CommRing R]
    (fuel : ℕ) (left right : List R) :
    fromCoefficients (karatsubaFuel fuel left right) =
      fromCoefficients left * fromCoefficients right := by
  induction fuel generalizing left right with
  | zero => exact fromCoefficients_multiplyCoefficientLists left right
  | succ fuel ih =>
      by_cases empty : left = [] ∨ right = []
      · rcases empty with hleft | hright
        · subst left
          simp [karatsubaFuel, fromCoefficients_empty]
        · subst right
          simp [karatsubaFuel, fromCoefficients_empty]
      · by_cases small : min left.length right.length < 64 ∨
          max left.length right.length >
            2 * min left.length right.length
        · simp only [karatsubaFuel, ite_eq_right empty, ite_eq_left small]
          exact fromCoefficients_multiplyCoefficientLists left right
        · let split := max left.length right.length / 2
          let leftLow := left.take split
          let leftHigh := left.drop split
          let rightLow := right.take split
          let rightHigh := right.drop split
          have balanced : max left.length right.length ≤
              2 * min left.length right.length := by omega
          have splitLeMin : split ≤ min left.length right.length := by
            dsimp [split]
            omega
          have leftLowLength : leftLow.length = split := by
            simp [leftLow, List.length_take, Nat.min_eq_left
              (splitLeMin.trans (Nat.min_le_left _ _))]
          have rightLowLength : rightLow.length = split := by
            simp [rightLow, List.length_take, Nat.min_eq_left
              (splitLeMin.trans (Nat.min_le_right _ _))]
          have leftSplit : leftLow ++ leftHigh = left := by
            exact List.take_append_drop split left
          have rightSplit : rightLow ++ rightHigh = right := by
            exact List.take_append_drop split right
          rw [karatsubaFuel]
          simp only [ite_eq_right empty, ite_eq_right small]
          change fromCoefficients
              (combineProducts split
                (karatsubaFuel fuel leftLow rightLow)
                (karatsubaFuel fuel
                  (addCoefficientLists leftLow leftHigh)
                  (addCoefficientLists rightLow rightHigh))
                (karatsubaFuel fuel leftHigh rightHigh)) =
              fromCoefficients left * fromCoefficients right
          rw [fromCoefficients_combineProducts,
            ih leftLow rightLow,
            ih (addCoefficientLists leftLow leftHigh)
              (addCoefficientLists rightLow rightHigh),
            ih leftHigh rightHigh]
          rw [← leftSplit, ← rightSplit]
          simpa only [leftLow, leftHigh, rightLow, rightHigh,
            fromCoefficients_addCoefficientLists] using
            (split_arrays_recombine leftLow leftHigh rightLow rightHigh
              split leftLowLength rightLowLength).symm

/-- The host's padded coefficient-wise addition has exactly the longer
    input length; cancellation does not shorten an unnormalized sum. -/
theorem length_addCoefficientLists {R : Type*} [CommRing R]
    (left right : List R) :
    (addCoefficientLists left right).length =
      max left.length right.length := by
  induction left generalizing right with
  | nil => simp [addCoefficientLists]
  | cons head tail ih =>
      cases right with
      | nil => simp [addCoefficientLists]
      | cons first rest =>
          simp [addCoefficientLists, ih]

/-- All three recursive operands are strictly shorter in maximum length
    whenever the balanced Karatsuba branch is taken. -/
theorem recursive_lengths_decrease {R : Type*} [CommRing R]
    (left right : List R)
    (balanced : ¬ (min left.length right.length < 64 ∨
      max left.length right.length >
        2 * min left.length right.length)) :
    let split := max left.length right.length / 2
    max (left.take split).length (right.take split).length <
        max left.length right.length ∧
      max (left.drop split).length (right.drop split).length <
        max left.length right.length ∧
      max (addCoefficientLists (left.take split) (left.drop split)).length
          (addCoefficientLists (right.take split) (right.drop split)).length <
        max left.length right.length := by
  simp only [length_addCoefficientLists, List.length_take,
    List.length_drop]
  omega

/-- The fuel-free recursion with the same small/unbalanced branch and three
    balanced recursive products as the Python and C# implementations. -/
def karatsuba {R : Type*} [CommRing R]
    (left right : List R) : List R :=
  if left = [] ∨ right = [] then []
  else if min left.length right.length < 64 ∨
      max left.length right.length >
        2 * min left.length right.length then
    multiplyCoefficientLists left right
  else
    let split := max left.length right.length / 2
    let leftLow := left.take split
    let leftHigh := left.drop split
    let rightLow := right.take split
    let rightHigh := right.drop split
    let low := karatsuba leftLow rightLow
    let high := karatsuba leftHigh rightHigh
    let sum := karatsuba
      (addCoefficientLists leftLow leftHigh)
      (addCoefficientLists rightLow rightHigh)
    combineProducts split low sum high
termination_by max left.length right.length
decreasing_by
  all_goals
    simp_wf
    try simp only [length_addCoefficientLists, List.length_take, List.length_drop]
    omega

theorem karatsuba_correct {R : Type*} [CommRing R]
    (left right : List R) :
    fromCoefficients (karatsuba left right) =
      fromCoefficients left * fromCoefficients right := by
  fun_induction karatsuba left right with
  | case1 left right empty =>
      rcases empty with hleft | hright
      · subst left; simp [fromCoefficients_empty]
      · subst right; simp [fromCoefficients_empty]
  | case2 left right empty small =>
      exact fromCoefficients_multiplyCoefficientLists left right
  | case3 left right empty small split leftLow leftHigh rightLow rightHigh
      low high sum ihLow ihHigh ihSum =>
      simp only [fromCoefficients_combineProducts]
      have splitLeMin : split ≤ min left.length right.length := by
        dsimp [split]
        omega
      have leftLowLength : leftLow.length = split := by
        simp [leftLow, List.length_take, Nat.min_eq_left
          (splitLeMin.trans (Nat.min_le_left _ _))]
      have rightLowLength : rightLow.length = split := by
        simp [rightLow, List.length_take, Nat.min_eq_left
          (splitLeMin.trans (Nat.min_le_right _ _))]
      dsimp only [low, high, sum]
      rw [ihLow, ihHigh, ihSum,
        fromCoefficients_addCoefficientLists,
        fromCoefficients_addCoefficientLists]
      conv_rhs =>
        rw [← List.take_append_drop split left,
          ← List.take_append_drop split right]
      simpa only [leftLow, leftHigh, rightLow, rightHigh] using
        (split_arrays_recombine leftLow leftHigh rightLow rightHigh
          split leftLowLength rightLowLength).symm

/-- Coefficient-list denotation commutes with any ring homomorphism. This
    makes the integer source convolution compatible with reduction to the
    prime field used by Schoof's quotient ring. -/
theorem map_fromCoefficients {R S : Type*}
    [CommRing R] [CommRing S]
    (hom : R →+* S) (values : List R) :
    (fromCoefficients values).map hom =
      fromCoefficients (values.map hom) := by
  induction values with
  | nil => simp [fromCoefficients_empty]
  | cons head tail ih =>
      simp only [List.map_cons, fromCoefficients_cons,
        Polynomial.map_add, Polynomial.map_mul,
        Polynomial.map_C, Polynomial.map_X, ih]

/-- Any number of recursive Karatsuba steps on the hosts' exact integer
    coefficient arrays denotes the expected product after `% p` casting.
    Trimming zero high coefficients does not change this polynomial. -/
theorem cast_karatsubaFuel_correct (p fuel : ℕ)
    (left right : List ℤ) :
    fromCoefficients
        (castCoefficients p (karatsubaFuel fuel left right)) =
      fromCoefficients (castCoefficients p left) *
        fromCoefficients (castCoefficients p right) := by
  let hom : ℤ →+* ZMod p := Int.castRingHom (ZMod p)
  have source := congrArg (Polynomial.map hom)
    (karatsubaFuel_correct fuel left right)
  rw [Polynomial.map_mul,
    map_fromCoefficients hom,
    map_fromCoefficients hom,
    map_fromCoefficients hom] at source
  have castEq (values : List ℤ) :
      castCoefficients p values = values.map hom := by
    induction values with
    | nil => rfl
    | cons head tail ih =>
        simp [castCoefficients, hom, ih]
  rw [castEq (karatsubaFuel fuel left right), castEq left, castEq right]
  exact source

/-- The hosts normalize every final convolution coefficient modulo `p` and
    trim high zeros. Those representation steps preserve the prime-field
    polynomial product proved for the integer recursion. -/
theorem normalized_karatsubaFuel_correct (p fuel : ℕ)
    (left right : List ℤ) :
    fromCoefficients
        (castCoefficients p
          (normalizeFieldArray p (karatsubaFuel fuel left right))) =
      fromCoefficients (castCoefficients p left) *
        fromCoefficients (castCoefficients p right) := by
  rw [normalizeFieldArray_polynomial]
  exact cast_karatsubaFuel_correct p fuel left right

/-- At the canonical integer-array boundary, the accelerated recursive
    convolution and the already proved source-shaped schoolbook loop return
    exactly the same list, not merely polynomials with the same value. -/
theorem normalized_karatsubaFuel_eq_source_schoolbook
    (p fuel : ℕ) [Fact (Nat.Prime p)]
    (left right : List ℤ) :
    normalizeFieldArray p (karatsubaFuel fuel left right) =
      multiplyIntegerLoops p left right := by
  have samePolynomial := (cast_karatsubaFuel_correct p fuel left right).trans
    (multiplyIntegerLoops_correct p left right).symm
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p
    (karatsubaFuel fuel left right)
    (multiplyIntegerLoops p left right) samePolynomial
  simpa only [normalizeFieldArray_multiplyIntegerLoops] using arrays

/-- The total, thresholded Karatsuba recursion has the same field
    polynomial product as the host's schoolbook reference. -/
theorem cast_karatsuba_correct (p : ℕ)
    (left right : List ℤ) :
    fromCoefficients (castCoefficients p (karatsuba left right)) =
      fromCoefficients (castCoefficients p left) *
        fromCoefficients (castCoefficients p right) := by
  let hom : ℤ →+* ZMod p := Int.castRingHom (ZMod p)
  have source := congrArg (Polynomial.map hom)
    (karatsuba_correct left right)
  rw [Polynomial.map_mul,
    map_fromCoefficients hom,
    map_fromCoefficients hom,
    map_fromCoefficients hom] at source
  have castEq (values : List ℤ) :
      castCoefficients p values = values.map hom := by
    induction values with
    | nil => rfl
    | cons head tail ih =>
        simp [castCoefficients, hom, ih]
  rw [castEq (karatsuba left right), castEq left, castEq right]
  exact source

/-- After canonical modular normalization, fuel-free Karatsuba returns
    exactly the verified schoolbook coefficient list. -/
theorem normalized_karatsuba_eq_source_schoolbook
    (p : ℕ) [Fact (Nat.Prime p)]
    (left right : List ℤ) :
    normalizeFieldArray p (karatsuba left right) =
      multiplyIntegerLoops p left right := by
  have samePolynomial := (cast_karatsuba_correct p left right).trans
    (multiplyIntegerLoops_correct p left right).symm
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p
    (karatsuba left right)
    (multiplyIntegerLoops p left right) samePolynomial
  simpa only [normalizeFieldArray_multiplyIntegerLoops] using arrays

end Cryptopals.SchoofKaratsuba
