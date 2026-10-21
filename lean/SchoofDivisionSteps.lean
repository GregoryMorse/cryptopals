import SchoofIntBridge

/-! The actual checked integer-array division-polynomial steps. A failure
is `none`, corresponding to the hosts' exception guards; no default zero
polynomial is substituted. Exact cubic division uses the manual divider. -/
namespace Cryptopals.SchoofDivisionSteps

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge

def oddDifference (p : Nat) (f : List Int) (upper middle lower high : Tagged (List Int)) :
    Option (Tagged (List Int)) :=
  sourceTaggedDifference p (sourceTaggedMul p f upper (sourceTaggedCube p f middle))
    (sourceTaggedMul p f lower (sourceTaggedCube p f high))

def oddStep (p : Nat) (f : List Int) (upper middle lower high : Tagged (List Int)) :
    Option (Tagged (List Int)) := do
  let answer ← oddDifference p f upper middle lower high
  if answer.usesY then none else some answer

def evenNumerator (p : Nat) (f : List Int)
    (middle upper left lower right : Tagged (List Int)) : Option (Tagged (List Int)) :=
  (sourceTaggedDifference p
    (sourceTaggedMul p f upper (sourceTaggedMul p f left left))
    (sourceTaggedMul p f lower (sourceTaggedMul p f right right))).map
      (sourceTaggedMul p f middle)

noncomputable def evenStep (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (middle upper left lower right : Tagged (List Int)) : Option (Tagged (List Int)) := do
  let numerator ← evenNumerator p [b, a, 0, 1] middle upper left lower right
  if numerator.usesY then none else
    let divided := sourceDivisionResult p [b, a, 0] numerator.coefficient 1 1 (by simp)
    if divided.2 = [] then
      some ⟨multiplyIntegerLoopsSkip p divided.1 [half], true⟩
    else none

theorem odd_difference_meaning (p : Nat) (a b : Int) (m : Int)
    (upper middle lower high : Tagged (List Int))
    (upperEq : castTagged p upper = classicalTagged (a : ZMod p) (b : ZMod p) (m + 2))
    (middleEq : castTagged p middle = classicalTagged (a : ZMod p) (b : ZMod p) m)
    (lowerEq : castTagged p lower = classicalTagged (a : ZMod p) (b : ZMod p) (m - 1))
    (highEq : castTagged p high = classicalTagged (a : ZMod p) (b : ZMod p) (m + 1)) :
    (oddDifference p [b, a, 0, 1] upper middle lower high).map (castTagged p) =
      some (classicalTagged (a : ZMod p) (b : ZMod p) (2 * m + 1)) := by
  simp only [oddDifference, cast_sourceTaggedDifference, cast_sourceTaggedMul,
    cast_sourceTaggedCube, shortCubic_coefficients, upperEq, middleEq, lowerEq, highEq]
  exact classicalTagged_odd_recurrence (a : ZMod p) (b : ZMod p) m

theorem odd_step_correct (p : Nat) (a b : Int) (m : Int)
    (upper middle lower high : Tagged (List Int))
    (upperEq : castTagged p upper = classicalTagged (a : ZMod p) (b : ZMod p) (m + 2))
    (middleEq : castTagged p middle = classicalTagged (a : ZMod p) (b : ZMod p) m)
    (lowerEq : castTagged p lower = classicalTagged (a : ZMod p) (b : ZMod p) (m - 1))
    (highEq : castTagged p high = classicalTagged (a : ZMod p) (b : ZMod p) (m + 1)) :
    ∃ answer, oddStep p [b, a, 0, 1] upper middle lower high = some answer ∧
      castTagged p answer = classicalTagged (a : ZMod p) (b : ZMod p) (2 * m + 1) := by
  obtain ⟨answer, observed, meaning⟩ := Option.map_eq_some_iff.mp
    (odd_difference_meaning p a b m upper middle lower high upperEq middleEq lowerEq highEq)
  have parity : answer.usesY = false := by
    have same := congrArg Tagged.usesY meaning
    simpa only [castTagged, classicalTagged, ite_eq_right (show ¬ Even (2 * m + 1) by simp)] using same
  exact ⟨answer, by simp [oddStep, observed, parity], meaning⟩

theorem even_numerator_meaning (p : Nat) (a b : Int) (m : Int)
    (middle upper left lower right : Tagged (List Int))
    (middleEq : castTagged p middle = classicalTagged (a : ZMod p) (b : ZMod p) m)
    (upperEq : castTagged p upper = classicalTagged (a : ZMod p) (b : ZMod p) (m + 2))
    (leftEq : castTagged p left = classicalTagged (a : ZMod p) (b : ZMod p) (m - 1))
    (lowerEq : castTagged p lower = classicalTagged (a : ZMod p) (b : ZMod p) (m - 2))
    (rightEq : castTagged p right = classicalTagged (a : ZMod p) (b : ZMod p) (m + 1)) :
    (evenNumerator p [b, a, 0, 1] middle upper left lower right).map (castTagged p) =
      some ⟨4 * cubic (a : ZMod p) (b : ZMod p) *
        (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (2 * m), false⟩ := by
  have mapped : castTagged p ∘ sourceTaggedMul p [b, a, 0, 1] middle =
      tagMul (cubic (a : ZMod p) (b : ZMod p)) (castTagged p middle) ∘ castTagged p := by
    funext value
    simp only [Function.comp_apply, cast_sourceTaggedMul, shortCubic_coefficients]
  unfold evenNumerator
  simp only [Option.map_map]
  rw [mapped, ← Option.map_map, cast_sourceTaggedDifference]
  simp only [cast_sourceTaggedMul, shortCubic_coefficients,
    middleEq, upperEq, leftEq, lowerEq, rightEq]
  exact classicalTagged_even_numerator (a : ZMod p) (b : ZMod p) m

theorem even_step_correct (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p) * (half : ZMod p) = 1) (m : Int)
    (middle upper left lower right : Tagged (List Int))
    (middleEq : castTagged p middle = classicalTagged (a : ZMod p) (b : ZMod p) m)
    (upperEq : castTagged p upper = classicalTagged (a : ZMod p) (b : ZMod p) (m + 2))
    (leftEq : castTagged p left = classicalTagged (a : ZMod p) (b : ZMod p) (m - 1))
    (lowerEq : castTagged p lower = classicalTagged (a : ZMod p) (b : ZMod p) (m - 2))
    (rightEq : castTagged p right = classicalTagged (a : ZMod p) (b : ZMod p) (m + 1)) :
    ∃ answer, evenStep p a b half middle upper left lower right = some answer ∧
      castTagged p answer = classicalTagged (a : ZMod p) (b : ZMod p) (2 * m) := by
  classical
  obtain ⟨answer, observed, meaning⟩ := Option.map_eq_some_iff.mp
    (even_numerator_meaning p a b m middle upper left lower right
      middleEq upperEq leftEq lowerEq rightEq)
  cases answer with | mk numerator parity =>
    have polynomial : fromCoefficients (castCoefficients p numerator) =
        4 * cubic (a : ZMod p) (b : ZMod p) *
          (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (2 * m) :=
      congrArg Tagged.coefficient meaning
    have noY : parity = false := congrArg Tagged.usesY meaning
    subst parity
    let divided := sourceDivisionResult p [b, a, 0] numerator 1 1 (by simp)
    have divisible : fromCoefficients (castCoefficients p ([b, a, 0] ++ [1])) ∣
        fromCoefficients (castCoefficients p numerator) := by
      rw [show [b, a, 0] ++ [1] = [b, a, 0, 1] by rfl, shortCubic_coefficients, polynomial]
      exact ⟨4 * (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (2 * m), by ring⟩
    have remainder : divided.2 = [] :=
      sourceDivisionResult_remainder_nil_of_dvd p [b, a, 0] numerator 1 1 (by simp) divisible
    have quotient : fromCoefficients (castCoefficients p divided.1) =
        4 * (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (2 * m) := by
      have exact := (sourceDivisionResult_exact p [b, a, 0] numerator 1 1 (by simp)).2
      simp only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one,
        show [b, a, 0] ++ [1] = [b, a, 0, 1] by rfl, shortCubic_coefficients, polynomial] at exact
      exact exact.trans (classicalTagged_even_division (a : ZMod p) (b : ZMod p) m).2
    let result : Tagged (List Int) := ⟨multiplyIntegerLoopsSkip p divided.1 [half], true⟩
    refine ⟨result, ?_, ?_⟩
    · simp only [evenStep, observed]
      change (if divided.2 = [] then some result else none) = some result
      exact ite_eq_left remainder
    · have halfPolynomial : (2 : Polynomial (ZMod p)) * C (half : ZMod p) = 1 := by
        simpa only [map_mul, map_ofNat, map_one] using congrArg (C : ZMod p →+* Polynomial (ZMod p)) halfLaw
      have resultMeaning : castTagged p result = evenQuotient
          (4 * (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (2 * m)) (C (half : ZMod p)) := by
        simp only [result, castTagged, evenQuotient, multiplyIntegerLoopsSkip_correct,
          quotient, castCoefficients, fromCoefficients_cons, fromCoefficients_empty,
          mul_zero, add_zero]
      rw [resultMeaning]
      exact classicalTagged_even_output (a : ZMod p) (b : ZMod p) m (C (half : ZMod p)) halfPolynomial

end Cryptopals.SchoofDivisionSteps
