import SEAAtkinHostList
import SchoofIntBridge
import SchoofKaratsuba

set_option autoImplicit false

/-! Integer coefficient route for the C# Atkin `Mul`--`Add`--`Div` Horner
step. The integer long division, normalization and Karatsuba multiplication
are the source-shaped Schoof operations already proved separately. -/
namespace Cryptopals.SEAAtkinIntegerCompose

open Polynomial
open SchoofTorsionRing SchoofIntBridge SchoofKaratsuba

private theorem one_inverse (p : Nat) :
    ((1 : Int) : ZMod p) * ((1 : Int) : ZMod p) = 1 := by simp

noncomputable def integerReduce (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow values : List Int) : List Int :=
  (sourceDivisionResult p modulusLow values 1 1 (one_inverse p)).2

theorem integer_reduce_correct (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow values : List Int) :
    fromCoefficients (castCoefficients p (integerReduce p modulusLow values)) =
      fromCoefficients (castCoefficients p values) %ₘ
        fromCoefficients (castCoefficients p (modulusLow ++ [1])) := by
  have exact := (sourceDivisionResult_exact p modulusLow values
    1 1 (one_inverse p)).1
  simpa [integerReduce, normalized_polynomial_is_scaled] using exact

noncomputable def integerCompose (p : Nat) [Fact (Nat.Prime p)]
    (modulusLow value : List Int) : List Int → List Int
  | [] => []
  | coefficient :: tail =>
      integerReduce p modulusLow
        (sourceIntegerAdd p
          (karatsuba (integerCompose p modulusLow value tail) value)
          [coefficient])

theorem integer_compose_eq_reverse_foldl (p : Nat)
    [Fact (Nat.Prime p)] (modulusLow value coefficients : List Int) :
    integerCompose p modulusLow value coefficients =
      coefficients.reverse.foldl
        (fun accumulator coefficient =>
          integerReduce p modulusLow
            (sourceIntegerAdd p (karatsuba accumulator value) [coefficient]))
        [] := by
  induction coefficients with
  | nil => rfl
  | cons coefficient tail ih =>
      simp only [integerCompose, List.reverse_cons, List.foldl_append,
        List.foldl_cons, List.foldl_nil]
      rw [ih]

theorem integer_compose_refines_reduced (p : Nat)
    [Fact (Nat.Prime p)] (modulusLow value coefficients : List Int) :
    let fiber := fromCoefficients
      (castCoefficients p (modulusLow ++ [1]))
    fromCoefficients
      (castCoefficients p (integerCompose p modulusLow value coefficients)) =
        SEAAtkinComposition.composeReduced fiber
          (fromCoefficients (castCoefficients p value))
          (castCoefficients p coefficients) := by
  induction coefficients with
  | nil => simp [integerCompose, SEAAtkinComposition.composeReduced,
      castCoefficients, fromCoefficients_empty]
  | cons coefficient tail ih =>
      simp only [integerCompose, castCoefficients]
      rw [integer_reduce_correct, sourceIntegerAdd_correct,
        cast_karatsuba_correct, ih]
      simp [SEAAtkinComposition.composeReduced, castCoefficients,
        fromCoefficients_cons, fromCoefficients_empty]

theorem integer_compose_at_root (p : Nat) [Fact (Nat.Prime p)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (modulusLow value coefficients : List Int) (root : K)
    (rootOfFiber : aeval root
      (fromCoefficients (castCoefficients p (modulusLow ++ [1]))) = 0) :
    aeval root (fromCoefficients
      (castCoefficients p (integerCompose p modulusLow value coefficients))) =
      aeval (aeval root (fromCoefficients (castCoefficients p value)))
        (fromCoefficients (castCoefficients p coefficients)) := by
  rw [integer_compose_refines_reduced,
    SEAAtkinComposition.compose_reduced_at_root
      (fromCoefficients (castCoefficients p (modulusLow ++ [1])))
      (fromCoefficients (castCoefficients p value))
      (castCoefficients p coefficients) root rootOfFiber,
    SEAAtkinHostList.from_coefficients_eq_schoof]

end Cryptopals.SEAAtkinIntegerCompose
