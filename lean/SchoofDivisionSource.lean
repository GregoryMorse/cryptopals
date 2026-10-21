import SchoofDivisionSteps
import SchoofOddDegree

/-! The hosts' complete manual division-polynomial evaluator. Fuel bounds
the recursive dependency depth, not the mathematical index supported.
Every reached guard and the cubic division are checked; the proof shows
that n+1 fuel always suffices, for every positive index. Memoization may
reuse these pure results and is not an assumed polynomial oracle. -/
namespace Cryptopals.SchoofDivisionSource

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofDivisionSteps

def base (p : Nat) (a b : Int) : Nat → Tagged (List Int)
  | 0 => ⟨[], false⟩
  | 1 => ⟨[1], false⟩
  | 2 => ⟨[2], true⟩
  | 3 => ⟨normalizeFieldArray p [-a * a, 12 * b, 6 * a, 0, 3], false⟩
  | 4 => ⟨multiplyIntegerLoopsSkip p [4]
      (normalizeFieldArray p [-8 * b * b - a ^ 3, -4 * a * b, -5 * a * a,
        20 * b, 5 * a, 0, 1]), true⟩
  | _ => ⟨[], false⟩

noncomputable def psiFuel (p : Nat) [Fact (Nat.Prime p)] (a b half : Int) :
    Nat → Nat → Option (Tagged (List Int))
  | 0, _ => none
  | fuel + 1, n =>
    if n ≤ 4 then some (base p a b n) else
      let m := n / 2
      if n % 2 = 1 then do
        let upper ← psiFuel p a b half fuel (m + 2)
        let middle ← psiFuel p a b half fuel m
        let lower ← psiFuel p a b half fuel (m - 1)
        let high ← psiFuel p a b half fuel (m + 1)
        oddStep p [b, a, 0, 1] upper middle lower high
      else do
        let upper ← psiFuel p a b half fuel (m + 2)
        let middle ← psiFuel p a b half fuel m
        let left ← psiFuel p a b half fuel (m - 1)
        let lower ← psiFuel p a b half fuel (m - 2)
        let right ← psiFuel p a b half fuel (m + 1)
        evenStep p a b half middle upper left lower right

theorem base_meaning (p : Nat) (a b : Int) (n : Nat) (positive : 0 < n) (small : n ≤ 4) :
    castTagged p (base p a b n) = classicalTagged (a : ZMod p) (b : ZMod p) (n : Int) := by
  interval_cases n
  · simp [base, castTagged, castCoefficients, fromCoefficients_cons, fromCoefficients_empty,
      classicalTagged_one]
  · simp [base, castTagged, castCoefficients, fromCoefficients_cons, fromCoefficients_empty,
      classicalTagged_two, map_ofNat]
  · simp only [Nat.cast_ofNat]
    rw [base, classicalTagged_three]
    simp only [castTagged, normalizeFieldArray_polynomial, castCoefficients,
      fromCoefficients_cons, fromCoefficients_empty, hostPsi3,
      Int.cast_mul, Int.cast_neg, Int.cast_ofNat, Int.cast_zero, map_zero,
      mul_zero, add_zero]
    congr 1
    ring
  · simp only [Nat.cast_ofNat]
    rw [base, classicalTagged_four]
    simp only [castTagged, multiplyIntegerLoopsSkip_correct, normalizeFieldArray_polynomial,
      castCoefficients, fromCoefficients_cons, fromCoefficients_empty, hostPsi4Core,
      Int.cast_sub, Int.cast_mul, Int.cast_pow, Int.cast_neg, Int.cast_ofNat, Int.cast_zero,
      Int.cast_one, map_zero, map_one, mul_zero, add_zero]
    congr 1
    simp only [map_ofNat, map_neg, map_sub, map_add, map_mul, map_pow]
    ring

theorem psiFuel_correct (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p) * (half : ZMod p) = 1) (n fuel : Nat)
    (positive : 0 < n) (enough : n < fuel) :
    ∃ answer, psiFuel p a b half fuel n = some answer ∧
      castTagged p answer = classicalTagged (a : ZMod p) (b : ZMod p) (n : Int) := by
  induction n using Nat.strong_induction_on generalizing fuel with
  | h n ih =>
    cases fuel with
    | zero => omega
    | succ fuel =>
      rw [psiFuel]
      by_cases small : n ≤ 4
      · rw [ite_eq_left small]
        exact ⟨base p a b n, rfl, base_meaning p a b n positive small⟩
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
        have upperCast : castTagged p upper = classicalTagged (a : ZMod p) (b : ZMod p) ((m : Int) + 2) := by
          simpa only [Nat.cast_add, Nat.cast_ofNat] using upperEq
        have leftCast : castTagged p left = classicalTagged (a : ZMod p) (b : ZMod p) ((m : Int) - 1) := by
          simpa only [Nat.cast_sub (by omega : 1 ≤ m), Nat.cast_one] using leftEq
        have rightCast : castTagged p right = classicalTagged (a : ZMod p) (b : ZMod p) ((m : Int) + 1) := by
          simpa only [Nat.cast_add, Nat.cast_one] using rightEq
        dsimp only [m] at upperReturned middleReturned leftReturned rightReturned
        by_cases odd : n % 2 = 1
        · rw [ite_eq_left odd]
          obtain ⟨answer, returned, meaning⟩ := odd_step_correct p a b (m : Int) upper middle left right
            upperCast middleEq leftCast rightCast
          refine ⟨answer, ?_, ?_⟩
          · simp only [upperReturned, middleReturned, leftReturned, rightReturned]
            exact returned
          · have index : (n : Int) = 2 * (m : Int) + 1 := by
              have same : n = 2 * m + 1 := by dsimp [m]; omega
              exact_mod_cast same
            simpa only [index] using meaning
        · rw [ite_eq_right odd]
          have middleLarge : 3 ≤ m := by dsimp [m]; omega
          obtain ⟨lower, lowerReturned, lowerEq⟩ :=
            ih (m - 2) (by omega) fuel (by omega) (by omega)
          dsimp only [m] at lowerReturned
          have lowerCast : castTagged p lower = classicalTagged (a : ZMod p) (b : ZMod p) ((m : Int) - 2) := by
            simpa only [Nat.cast_sub (by omega : 2 ≤ m), Nat.cast_ofNat] using lowerEq
          obtain ⟨answer, returned, meaning⟩ := even_step_correct p a b half halfLaw (m : Int)
            middle upper left lower right middleEq upperCast leftCast lowerCast rightCast
          refine ⟨answer, ?_, ?_⟩
          · simp only [upperReturned, middleReturned, leftReturned, lowerReturned, rightReturned]
            exact returned
          · have index : (n : Int) = 2 * (m : Int) := by
              have same : n = 2 * m := by dsimp [m]; omega
              exact_mod_cast same
            simpa only [index] using meaning

noncomputable def divisionPolynomial (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (n : Nat) :
    Option (List Int) :=
  if p ≤ 3 ∨ n = 0 ∨ n % 2 ≠ 1 then none else do
    let half ← manualInverseInt p 2
    let answer ← psiFuel p (a % (p : Int)) (b % (p : Int)) half (n + 1) n
    if answer.usesY then none else some answer.coefficient

theorem divisionPolynomial_correct (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (n : Nat)
    (largeField : 3 < p) (positive : 0 < n) (odd : n % 2 = 1) :
    ∃ coefficients, divisionPolynomial p a b n = some coefficients ∧
      fromCoefficients (castCoefficients p coefficients) =
        (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int) := by
  have twoNonzero : (2 : ZMod p) ≠ 0 := by
    intro zero
    have divides := (ZMod.natCast_eq_zero_iff 2 p).mp zero
    have bound := Nat.le_of_dvd (by decide : 0 < 2) divides
    omega
  obtain ⟨half, inverseReturned, halfLaw⟩ := manualInverseInt_correct p 2
    (by simpa only [Int.cast_ofNat] using twoNonzero)
  have halfLaw' : (2 : ZMod p) * (half : ZMod p) = 1 := by
    simpa only [Int.cast_ofNat] using halfLaw
  obtain ⟨answer, returned, rawMeaning⟩ := psiFuel_correct p (a % (p : Int)) (b % (p : Int))
    half halfLaw' n (n + 1) positive (by omega)
  have meaning : castTagged p answer = classicalTagged (a : ZMod p) (b : ZMod p) (n : Int) := by
    simpa only [cast_mod] using rawMeaning
  have notEven : ¬ Even (n : Int) := by
    rintro ⟨m, equation⟩
    omega
  have parity : answer.usesY = false := by
    have same := congrArg Tagged.usesY meaning
    simpa only [castTagged, classicalTagged, ite_eq_right notEven] using same
  refine ⟨answer.coefficient, ?_, ?_⟩
  · simp [divisionPolynomial, show ¬ p ≤ 3 by omega, show n ≠ 0 by omega, odd,
      inverseReturned, returned, parity]
  · have same := congrArg Tagged.coefficient meaning
    simpa only [castTagged, classicalTagged, ite_eq_right notEven] using same

theorem divisionPolynomial_returned_meaning (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (n : Nat) (largeField : 3 < p) (positive : 0 < n) (odd : n % 2 = 1)
    (coefficients : List Int) (returned : divisionPolynomial p a b n = some coefficients) :
    fromCoefficients (castCoefficients p coefficients) =
      (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int) := by
  obtain ⟨actual, observed, meaning⟩ := divisionPolynomial_correct p a b n largeField positive odd
  have same : actual = coefficients := Option.some.inj (observed.symm.trans returned)
  simpa only [same] using meaning

theorem divisionPolynomial_degree_guards (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat)
    (largeField : 3 < p) (largeIndex : 2 < ell) (odd : ell % 2 = 1)
    (primeToField : (ell : ZMod p) ≠ 0) (coefficients : List Int)
    (returned : divisionPolynomial p a b ell = some coefficients) :
    let normalized := normalizeFieldArray p coefficients
    normalized.length = (ell ^ 2 - 1) / 2 + 1 ∧
      1 < normalized.length ∧
        ∀ nonempty : normalized ≠ [], ((normalized.getLast nonempty : Int) : ZMod p) ≠ 0 := by
  have meaning := divisionPolynomial_returned_meaning p a b ell largeField (by omega) odd coefficients returned
  have oddNat : Odd ell := Nat.odd_iff.mpr odd
  have notEven : ¬ Even (ell : Int) := by
    rintro ⟨m, equation⟩
    omega
  have represents : castTagged p ⟨coefficients, false⟩ =
      classicalTagged (a : ZMod p) (b : ZMod p) (ell : Int) := by
    simp only [castTagged, classicalTagged, ite_eq_right notEven, meaning]
  exact ⟨(SchoofOddDegree.source_odd_normalized_length p a b ell oddNat largeIndex primeToField
    ⟨coefficients, false⟩ represents).2,
    SchoofOddDegree.source_odd_host_degree_guards p a b ell oddNat largeIndex primeToField
      ⟨coefficients, false⟩ represents⟩
end Cryptopals.SchoofDivisionSource
