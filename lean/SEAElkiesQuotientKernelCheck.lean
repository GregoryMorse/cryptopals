import SchoofTorsionRing
import SEAElkiesHomogeneousHorner

set_option autoImplicit false

/-! Specialization of the Elkies hosts' homogenized kernel check from a
polynomial-pair quotient to every point above a root of its modulus. The
Jacobian scalar loop and component-splitting coverage are separate gates. -/
namespace Cryptopals.SEAElkiesQuotientKernelCheck

open Polynomial SchoofTorsionRing SEAElkiesHomogeneousHorner

variable {K : Type*} [Field K]

private theorem descending_fold_from_coefficients
    (lowerDescending ascending : List K) :
    lowerDescending.foldl
      (fun polynomial coefficient => polynomial * X + C coefficient)
      (fromCoefficients ascending) =
    fromCoefficients (lowerDescending.reverse ++ ascending) := by
  induction lowerDescending generalizing ascending with
  | nil => simp
  | cons coefficient rest ih =>
      simp only [List.foldl_cons, List.reverse_cons]
      have first : fromCoefficients ascending * X + C coefficient =
          fromCoefficients (coefficient :: ascending) := by
        rw [fromCoefficients_cons]
        ring
      rw [first, ih]
      simp [List.append_assoc]

theorem polynomial_from_low_first_coefficients
    (leading : K) (lowerDescending : List K) :
    polynomialFromDescending leading lowerDescending =
      fromCoefficients (lowerDescending.reverse ++ [leading]) := by
  have singleton : fromCoefficients [leading] = (C leading : K[X]) := by
    simp [fromCoefficients_cons, fromCoefficients_empty]
  unfold polynomialFromDescending
  rw [← singleton]
  exact descending_fold_from_coefficients lowerDescending [leading]

noncomputable def quotientStep (psi f : K[X]) (X Z2 : Pair K[X])
    (state : Pair K[X] × Pair K[X]) (coefficient : K) :
    Pair K[X] × Pair K[X] :=
  let nextPower := quotientMul psi f state.1 Z2
  (nextPower,
    reducePair psi (add (quotientMul psi f state.2 X)
      (quotientMul psi f (constant (C coefficient)) nextPower)))

noncomputable def quotientKernelAt (psi f : K[X]) (X Z : Pair K[X])
    (leading : K) (lowerDescending : List K) :
    Pair K[X] × Pair K[X] :=
  let Z2 := quotientMul psi f Z Z
  lowerDescending.foldl (quotientStep psi f X Z2)
    (one, constant (C leading))

private theorem evaluate_one (x y : K) :
    evaluateAt x y (one : Pair K[X]) = 1 := by
  simp [evaluateAt, one]

private theorem evaluate_constant (x y coefficient : K) :
    evaluateAt x y (constant (C coefficient) : Pair K[X]) = coefficient := by
  simp [evaluateAt, constant]

private theorem evaluate_add (x y : K) (left right : Pair K[X]) :
    evaluateAt x y (add left right) =
      evaluateAt x y left + evaluateAt x y right := by
  simp [evaluateAt, add]
  ring

theorem quotient_step_evaluate (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (X Z2 : Pair K[X]) (state : Pair K[X] × Pair K[X])
    (coefficient : K) :
    (evaluateAt x y (quotientStep psi f X Z2 state coefficient).1,
      evaluateAt x y (quotientStep psi f X Z2 state coefficient).2) =
    projectiveStep (evaluateAt x y X) (evaluateAt x y Z2)
      (evaluateAt x y state.1, evaluateAt x y state.2) coefficient := by
  rcases state with ⟨power, value⟩
  dsimp [quotientStep, projectiveStep]
  apply Prod.ext
  · exact quotientMul_evaluate psi f x y root curveEquation power Z2
  · rw [reducePair_evaluate psi x y root]
    rw [evaluate_add]
    simp only [quotientMul_evaluate psi f x y root curveEquation,
      evaluate_constant]

theorem quotient_foldl_evaluate (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (X Z2 : Pair K[X]) (state : Pair K[X] × Pair K[X])
    (lowerDescending : List K) :
    (evaluateAt x y (lowerDescending.foldl (quotientStep psi f X Z2) state).1,
      evaluateAt x y (lowerDescending.foldl (quotientStep psi f X Z2) state).2) =
    lowerDescending.foldl
      (projectiveStep (evaluateAt x y X) (evaluateAt x y Z2))
      (evaluateAt x y state.1, evaluateAt x y state.2) := by
  induction lowerDescending generalizing state with
  | nil => rfl
  | cons coefficient rest ih =>
      simp only [List.foldl_cons]
      rw [ih, quotient_step_evaluate psi f x y root curveEquation X Z2]

theorem quotient_kernel_at_evaluate (psi f : K[X]) (x y : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (X Z : Pair K[X]) (leading : K) (lowerDescending : List K) :
    (evaluateAt x y (quotientKernelAt psi f X Z leading lowerDescending).1,
      evaluateAt x y (quotientKernelAt psi f X Z leading lowerDescending).2) =
    projectiveHorner (evaluateAt x y X) (evaluateAt x y Z ^ 2)
      leading lowerDescending := by
  simp only [quotientKernelAt, projectiveHorner]
  rw [quotient_foldl_evaluate psi f x y root curveEquation]
  rw [quotientMul_evaluate psi f x y root curveEquation]
  simp [evaluate_one, evaluate_constant, pow_two]

theorem quotient_kernel_zero_implies_root (psi f : K[X]) (x y affine : K)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (X Z : Pair K[X]) (leading : K) (lowerDescending : List K)
    (coordinate : evaluateAt x y X = affine * evaluateAt x y Z ^ 2)
    (nonzero : evaluateAt x y Z ≠ 0)
    (vanishes : (quotientKernelAt psi f X Z leading lowerDescending).2 = zero) :
    (polynomialFromDescending leading lowerDescending).eval affine = 0 := by
  have evaluated : evaluateAt x y
      (quotientKernelAt psi f X Z leading lowerDescending).2 =
      (projectiveHorner (evaluateAt x y X) (evaluateAt x y Z ^ 2)
        leading lowerDescending).2 := by
    simpa only using congrArg Prod.snd
      (quotient_kernel_at_evaluate psi f x y root curveEquation
        X Z leading lowerDescending)
  have zeroValue : evaluateAt x y
      (quotientKernelAt psi f X Z leading lowerDescending).2 = 0 := by
    rw [vanishes]
    simp [evaluateAt, zero]
  rw [evaluated] at zeroValue
  exact projective_horner_zero_implies_polynomial_root
    (evaluateAt x y X) (evaluateAt x y Z ^ 2) affine leading
    lowerDescending coordinate (pow_ne_zero _ nonzero) zeroValue

end Cryptopals.SEAElkiesQuotientKernelCheck
