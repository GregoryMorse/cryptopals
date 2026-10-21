import SchoofDivisionSource
import SchoofDivisionCanonical

/-! A second manual route: even intermediates store pre-psi, so the
recurrence uses only integer-array multiplication and subtraction. It
needs neither an inverse of two nor division by the curve cubic. -/
namespace Cryptopals.SchoofDivisionFree

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge

def base (p : Nat) (a b : Int) : Nat → List Int
  | 0 => []
  | 1 | 2 => [1]
  | 3 => normalizeFieldArray p [-a * a, 12 * b, 6 * a, 0, 3]
  | 4 => multiplyIntegerLoopsSkip p [2]
      (normalizeFieldArray p [-8 * b * b - a ^ 3, -4 * a * b, -5 * a * a,
        20 * b, 5 * a, 0, 1])
  | _ => []

def cube (p : Nat) (value : List Int) : List Int :=
  multiplyIntegerLoopsSkip p (multiplyIntegerLoopsSkip p value value) value

def psi2Fourth (p : Nat) (a b : Int) : List Int :=
  let squared := multiplyIntegerLoopsSkip p [4] [b, a, 0, 1]
  multiplyIntegerLoopsSkip p squared squared

def oddStep (p : Nat) (a b : Int) (m : Nat) (upper middle lower high : List Int) : List Int :=
  let left := multiplyIntegerLoopsSkip p upper (cube p middle)
  let right := multiplyIntegerLoopsSkip p lower (cube p high)
  if m % 2 = 0 then sourceIntegerDifference p (multiplyIntegerLoopsSkip p left (psi2Fourth p a b)) right
  else sourceIntegerDifference p left (multiplyIntegerLoopsSkip p right (psi2Fourth p a b))

def evenStep (p : Nat) (middle upper left lower right : List Int) : List Int :=
  multiplyIntegerLoopsSkip p middle (sourceIntegerDifference p
    (multiplyIntegerLoopsSkip p (multiplyIntegerLoopsSkip p left left) upper)
    (multiplyIntegerLoopsSkip p lower (multiplyIntegerLoopsSkip p right right)))

def prePsiFuel (p : Nat) (a b : Int) : Nat → Nat → Option (List Int)
  | 0, _ => none
  | fuel + 1, n =>
    if n ≤ 4 then some (base p a b n) else
      let m := n / 2
      if n % 2 = 1 then do
        let upper ← prePsiFuel p a b fuel (m + 2)
        let middle ← prePsiFuel p a b fuel m
        let lower ← prePsiFuel p a b fuel (m - 1)
        let high ← prePsiFuel p a b fuel (m + 1)
        some (oddStep p a b m upper middle lower high)
      else do
        let upper ← prePsiFuel p a b fuel (m + 2)
        let middle ← prePsiFuel p a b fuel m
        let left ← prePsiFuel p a b fuel (m - 1)
        let lower ← prePsiFuel p a b fuel (m - 2)
        let right ← prePsiFuel p a b fuel (m + 1)
        some (evenStep p middle upper left lower right)

def divisionPolynomial (p : Nat) (a b : Int) (n : Nat) : Option (List Int) :=
  if p ≤ 3 ∨ n = 0 ∨ n % 2 ≠ 1 then none
  else (prePsiFuel p (a % (p : Int)) (b % (p : Int)) (n + 1) n).map (normalizeFieldArray p)

theorem base_meaning (p : Nat) (a b : Int) (n : Nat) (small : n ≤ 4) :
    fromCoefficients (castCoefficients p (base p a b n)) =
      (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int) := by
  interval_cases n
  · simp [base, castCoefficients, fromCoefficients_empty, WeierstrassCurve.preΨ_zero]
  · simp [base, castCoefficients, fromCoefficients_cons, fromCoefficients_empty, WeierstrassCurve.preΨ_one]
  · simp [base, castCoefficients, fromCoefficients_cons, fromCoefficients_empty, WeierstrassCurve.preΨ_two]
  · simp only [Nat.cast_ofNat, base, WeierstrassCurve.preΨ_three,
      normalizeFieldArray_polynomial, castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
    rw [← hostPsi3_eq_classical]
    simp only [hostPsi3, Int.cast_mul, Int.cast_neg, Int.cast_ofNat, Int.cast_zero,
      map_zero, mul_zero, add_zero]
    ring
  · simp only [Nat.cast_ofNat, base, WeierstrassCurve.preΨ_four,
      multiplyIntegerLoopsSkip_correct, normalizeFieldArray_polynomial,
      castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
    rw [← hostPsi4Core_eq_classical]
    simp only [hostPsi4Core, Int.cast_sub, Int.cast_mul, Int.cast_pow, Int.cast_neg,
      Int.cast_ofNat, Int.cast_zero, Int.cast_one, map_zero, map_one, mul_zero, add_zero]
    simp only [map_ofNat, map_sub, map_neg, map_add, map_mul, map_pow]
    ring

theorem cube_meaning (p : Nat) (value : List Int) :
    fromCoefficients (castCoefficients p (cube p value)) =
      fromCoefficients (castCoefficients p value) ^ 3 := by
  simp only [cube, multiplyIntegerLoopsSkip_correct]
  ring

theorem psi2Fourth_meaning (p : Nat) (a b : Int) :
    fromCoefficients (castCoefficients p (psi2Fourth p a b)) =
      (4 * cubic (a : ZMod p) (b : ZMod p)) ^ 2 := by
  simp only [psi2Fourth, multiplyIntegerLoopsSkip_correct, shortCubic_coefficients]
  simp only [castCoefficients, fromCoefficients_cons, fromCoefficients_empty,
    Int.cast_ofNat, mul_zero, add_zero, map_ofNat]
  ring

theorem odd_step_meaning (p : Nat) (a b : Int) (m : Nat) (upper middle lower high : List Int)
    (upperEq : fromCoefficients (castCoefficients p upper) = (shortCurve (a : ZMod p) (b : ZMod p)).preΨ ((m : Int) + 2))
    (middleEq : fromCoefficients (castCoefficients p middle) = (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (m : Int))
    (lowerEq : fromCoefficients (castCoefficients p lower) = (shortCurve (a : ZMod p) (b : ZMod p)).preΨ ((m : Int) - 1))
    (highEq : fromCoefficients (castCoefficients p high) = (shortCurve (a : ZMod p) (b : ZMod p)).preΨ ((m : Int) + 1)) :
    fromCoefficients (castCoefficients p (oddStep p a b m upper middle lower high)) =
      (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (2 * (m : Int) + 1) := by
  rw [shortCurve_prePsi_odd_host (a : ZMod p) (b : ZMod p) (m : Int)]
  by_cases parity : m % 2 = 0
  · have even : Even (m : Int) := by exact_mod_cast (Nat.even_iff.mpr parity)
    simp only [oddStep, ite_eq_left parity, sourceIntegerDifference_correct, multiplyIntegerLoopsSkip_correct,
      cube_meaning, psi2Fourth_meaning, upperEq, middleEq, lowerEq, highEq, ite_eq_left even, _root_.mul_one]
  · have notEven : ¬ Even (m : Int) := by rintro ⟨k, equation⟩; omega
    simp only [oddStep, ite_eq_right parity, sourceIntegerDifference_correct, multiplyIntegerLoopsSkip_correct,
      cube_meaning, psi2Fourth_meaning, upperEq, middleEq, lowerEq, highEq, ite_eq_right notEven, _root_.mul_one]

theorem even_step_meaning (p : Nat) (a b : Int) (m : Int) (middle upper left lower right : List Int)
    (middleEq : fromCoefficients (castCoefficients p middle) = (shortCurve (a : ZMod p) (b : ZMod p)).preΨ m)
    (upperEq : fromCoefficients (castCoefficients p upper) = (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (m + 2))
    (leftEq : fromCoefficients (castCoefficients p left) = (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (m - 1))
    (lowerEq : fromCoefficients (castCoefficients p lower) = (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (m - 2))
    (rightEq : fromCoefficients (castCoefficients p right) = (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (m + 1)) :
    fromCoefficients (castCoefficients p (evenStep p middle upper left lower right)) =
      (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (2 * m) := by
  simp only [evenStep, multiplyIntegerLoopsSkip_correct, sourceIntegerDifference_correct,
    middleEq, upperEq, leftEq, lowerEq, rightEq]
  rw [shortCurve_prePsi_even_host]
  ring

theorem prePsiFuel_correct (p : Nat) (a b : Int) (n fuel : Nat)
    (positive : 0 < n) (enough : n < fuel) :
    ∃ answer, prePsiFuel p a b fuel n = some answer ∧
      fromCoefficients (castCoefficients p answer) =
        (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int) := by
  induction n using Nat.strong_induction_on generalizing fuel with
  | h n ih =>
    cases fuel with
    | zero => omega
    | succ fuel =>
      rw [prePsiFuel]
      by_cases small : n ≤ 4
      · rw [ite_eq_left small]
        exact ⟨base p a b n, rfl, base_meaning p a b n small⟩
      · rw [ite_eq_right small]
        let m := n / 2
        have large : 5 ≤ n := by omega
        have upperLt : m + 2 < n := by dsimp [m]; omega
        have middleLt : m < n := by omega
        have leftLt : m - 1 < n := by omega
        have rightLt : m + 1 < n := by omega
        have mPositive : 2 ≤ m := by dsimp [m]; omega
        obtain ⟨upper, upperReturned, upperEq⟩ := ih (m + 2) upperLt fuel (by omega) (by omega)
        obtain ⟨middle, middleReturned, middleEq⟩ := ih m middleLt fuel (by omega) (by omega)
        obtain ⟨left, leftReturned, leftEq⟩ := ih (m - 1) leftLt fuel (by omega) (by omega)
        obtain ⟨right, rightReturned, rightEq⟩ := ih (m + 1) rightLt fuel (by omega) (by omega)
        have upperCast : fromCoefficients (castCoefficients p upper) =
            (shortCurve (a : ZMod p) (b : ZMod p)).preΨ ((m : Int) + 2) := by
          simpa only [Nat.cast_add, Nat.cast_ofNat] using upperEq
        have leftCast : fromCoefficients (castCoefficients p left) =
            (shortCurve (a : ZMod p) (b : ZMod p)).preΨ ((m : Int) - 1) := by
          simpa only [Nat.cast_sub (by omega : 1 ≤ m), Nat.cast_one] using leftEq
        have rightCast : fromCoefficients (castCoefficients p right) =
            (shortCurve (a : ZMod p) (b : ZMod p)).preΨ ((m : Int) + 1) := by
          simpa only [Nat.cast_add, Nat.cast_one] using rightEq
        dsimp only [m] at upperReturned middleReturned leftReturned rightReturned
        by_cases odd : n % 2 = 1
        · rw [ite_eq_left odd]
          refine ⟨oddStep p a b m upper middle left right, ?_, ?_⟩
          · simp only [upperReturned, middleReturned, leftReturned, rightReturned]
            rfl
          · have index : (n : Int) = 2 * (m : Int) + 1 := by
              have same : n = 2 * m + 1 := by dsimp [m]; omega
              exact_mod_cast same
            rw [index]
            exact odd_step_meaning p a b m upper middle left right upperCast middleEq leftCast rightCast
        · rw [ite_eq_right odd]
          have middleLarge : 3 ≤ m := by dsimp [m]; omega
          obtain ⟨lower, lowerReturned, lowerEq⟩ :=
            ih (m - 2) (by omega) fuel (by omega) (by omega)
          dsimp only [m] at lowerReturned
          have lowerCast : fromCoefficients (castCoefficients p lower) =
              (shortCurve (a : ZMod p) (b : ZMod p)).preΨ ((m : Int) - 2) := by
            simpa only [Nat.cast_sub (by omega : 2 ≤ m), Nat.cast_ofNat] using lowerEq
          refine ⟨evenStep p middle upper left lower right, ?_, ?_⟩
          · simp only [upperReturned, middleReturned, leftReturned, lowerReturned, rightReturned]
            rfl
          · have index : (n : Int) = 2 * (m : Int) := by
              have same : n = 2 * m := by dsimp [m]; omega
              exact_mod_cast same
            rw [index]
            exact even_step_meaning p a b (m : Int) middle upper left lower right
              middleEq upperCast leftCast lowerCast rightCast

theorem divisionPolynomial_correct (p : Nat) (a b : Int) (n : Nat)
    (largeField : 3 < p) (positive : 0 < n) (odd : n % 2 = 1) :
    ∃ coefficients, divisionPolynomial p a b n = some coefficients ∧
      fromCoefficients (castCoefficients p coefficients) =
        (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int) := by
  obtain ⟨answer, returned, meaning⟩ := prePsiFuel_correct p (a % (p : Int)) (b % (p : Int)) n (n + 1) positive (by omega)
  refine ⟨normalizeFieldArray p answer, ?_, ?_⟩
  · simp [divisionPolynomial, show ¬ p ≤ 3 by omega, Nat.ne_of_gt positive, odd, returned]
  · simpa only [normalizeFieldArray_polynomial, cast_mod] using meaning

theorem divisionPolynomial_returned_meaning (p : Nat) (a b : Int) (n : Nat)
    (largeField : 3 < p) (positive : 0 < n) (odd : n % 2 = 1)
    (coefficients : List Int) (returned : divisionPolynomial p a b n = some coefficients) :
    fromCoefficients (castCoefficients p coefficients) =
      (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int) := by
  obtain ⟨actual, observed, meaning⟩ := divisionPolynomial_correct p a b n largeField positive odd
  have same : actual = coefficients := Option.some.inj (observed.symm.trans returned)
  simpa only [same] using meaning

theorem divisionPolynomial_canonical (p : Nat) (a b : Int) (n : Nat) (coefficients : List Int)
    (returned : divisionPolynomial p a b n = some coefficients) :
    normalizeFieldArray p coefficients = coefficients := by
  unfold divisionPolynomial at returned
  split at returned
  · cases returned
  · obtain ⟨actual, _, same⟩ := Option.map_eq_some_iff.mp returned
    rw [← same]
    exact normalizeFieldArray_idempotent p actual

/-- Both complete manual algorithms agree literally, including rejection
of unsupported indices, rather than only agreeing on a test fixture. -/
theorem divisionPolynomial_eq_tagged (p : Nat) [Fact (Nat.Prime p)] (largeField : 3 < p)
    (a b : Int) (n : Nat) :
    divisionPolynomial p a b n = SchoofDivisionSource.divisionPolynomial p a b n := by
  by_cases zero : n = 0
  · simp [divisionPolynomial, SchoofDivisionSource.divisionPolynomial, zero]
  by_cases odd : n % 2 = 1
  · obtain ⟨left, leftReturned, leftMeaning⟩ := divisionPolynomial_correct p a b n largeField (by omega) odd
    obtain ⟨right, rightReturned, rightMeaning⟩ :=
      SchoofDivisionSource.divisionPolynomial_correct p a b n largeField (by omega) odd
    have equal := normalizeFieldArray_eq_of_polynomial_eq p left right (leftMeaning.trans rightMeaning.symm)
    rw [divisionPolynomial_canonical p a b n left leftReturned,
      SchoofDivisionCanonical.divisionPolynomial_canonical p largeField a b n (by omega) odd right rightReturned] at equal
    rw [leftReturned, rightReturned, equal]
  · simp [divisionPolynomial, SchoofDivisionSource.divisionPolynomial, odd]

end Cryptopals.SchoofDivisionFree
