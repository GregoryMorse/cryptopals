import SchoofComponentSplit
import SEAElkiesQuotientKernelCheck

set_option autoImplicit false

/-! Evaluate a base-field quotient-pair kernel check at a torsion root in
an extension field. This is the algebraic-closure direction needed to turn
base-field arrays into the universal root premises of the acceptance proof. -/
namespace Cryptopals.SEAElkiesKernelBaseChange

open Polynomial SchoofTorsionRing SEAElkiesHomogeneousHorner
open SEAElkiesQuotientKernelCheck

variable {F E : Type*} [Field F] [Field E] [DecidableEq F]

def evaluateAtHom (hom : F →+* E) (x y : E)
    (value : Pair F[X]) : E :=
  value.constant.eval₂ hom x + value.timesY.eval₂ hom x * y

omit [DecidableEq F] in
theorem evaluate_reducePair (hom : F →+* E) (psi : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0) (value : Pair F[X]) :
    evaluateAtHom hom x y (reducePair psi value) =
      evaluateAtHom hom x y value := by
  simp [evaluateAtHom, reducePair, reduce,
    SchoofComponentSplit.eval₂_remainder_at_root hom psi _ x root]

omit [DecidableEq F] in
theorem evaluate_add (hom : F →+* E) (x y : E)
    (left right : Pair F[X]) :
    evaluateAtHom hom x y (add left right) =
      evaluateAtHom hom x y left + evaluateAtHom hom x y right := by
  simp [evaluateAtHom, add, Polynomial.eval₂_add]
  ring

omit [DecidableEq F] in
theorem evaluate_mul (hom : F →+* E) (f : F[X]) (x y : E)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : Pair F[X]) :
    evaluateAtHom hom x y (mul f left right) =
      evaluateAtHom hom x y left * evaluateAtHom hom x y right := by
  simp only [evaluateAtHom, mul, Polynomial.eval₂_add,
    Polynomial.eval₂_mul]
  rw [← curveEquation]
  ring

omit [DecidableEq F] in
theorem evaluate_quotientMul (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (left right : Pair F[X]) :
    evaluateAtHom hom x y (quotientMul psi f left right) =
      evaluateAtHom hom x y left * evaluateAtHom hom x y right := by
  rw [quotientMul, evaluate_reducePair hom psi x y root,
    evaluate_mul hom f x y curveEquation]

omit [DecidableEq F] in
private theorem evaluate_one (hom : F →+* E) (x y : E) :
    evaluateAtHom hom x y (one : Pair F[X]) = 1 := by
  simp [evaluateAtHom, one]

omit [DecidableEq F] in
private theorem evaluate_constant (hom : F →+* E) (x y : E)
    (coefficient : F) :
    evaluateAtHom hom x y (constant (C coefficient) : Pair F[X]) =
      hom coefficient := by
  simp [evaluateAtHom, constant]

omit [DecidableEq F] in
theorem quotient_step_evaluate (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (X Z2 : Pair F[X]) (state : Pair F[X] × Pair F[X])
    (coefficient : F) :
    (evaluateAtHom hom x y (quotientStep psi f X Z2 state coefficient).1,
      evaluateAtHom hom x y (quotientStep psi f X Z2 state coefficient).2) =
    projectiveStep (evaluateAtHom hom x y X) (evaluateAtHom hom x y Z2)
      (evaluateAtHom hom x y state.1, evaluateAtHom hom x y state.2)
      (hom coefficient) := by
  rcases state with ⟨power, value⟩
  dsimp [quotientStep, projectiveStep]
  apply Prod.ext
  · exact evaluate_quotientMul hom psi f x y root curveEquation power Z2
  · rw [evaluate_reducePair hom psi x y root]
    rw [evaluate_add]
    simp only [evaluate_quotientMul hom psi f x y root curveEquation,
      evaluate_constant]

omit [DecidableEq F] in
theorem quotient_foldl_evaluate (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (X Z2 : Pair F[X]) (state : Pair F[X] × Pair F[X])
    (lowerDescending : List F) :
    (evaluateAtHom hom x y
        (lowerDescending.foldl (quotientStep psi f X Z2) state).1,
      evaluateAtHom hom x y
        (lowerDescending.foldl (quotientStep psi f X Z2) state).2) =
    (lowerDescending.map hom).foldl
      (projectiveStep (evaluateAtHom hom x y X) (evaluateAtHom hom x y Z2))
      (evaluateAtHom hom x y state.1, evaluateAtHom hom x y state.2) := by
  induction lowerDescending generalizing state with
  | nil => rfl
  | cons coefficient rest ih =>
      simp only [List.foldl_cons, List.map_cons]
      rw [ih, quotient_step_evaluate hom psi f x y root curveEquation X Z2]

omit [DecidableEq F] in
theorem quotient_kernel_at_evaluate (hom : F →+* E) (psi f : F[X])
    (x y : E) (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (X Z : Pair F[X]) (leading : F) (lowerDescending : List F) :
    (evaluateAtHom hom x y
        (quotientKernelAt psi f X Z leading lowerDescending).1,
      evaluateAtHom hom x y
        (quotientKernelAt psi f X Z leading lowerDescending).2) =
    projectiveHorner (evaluateAtHom hom x y X)
      (evaluateAtHom hom x y Z ^ 2)
      (hom leading) (lowerDescending.map hom) := by
  simp only [quotientKernelAt, projectiveHorner]
  rw [quotient_foldl_evaluate hom psi f x y root curveEquation]
  rw [evaluate_quotientMul hom psi f x y root curveEquation]
  simp [evaluate_one, evaluate_constant, pow_two]

omit [DecidableEq F] in
private theorem polynomial_foldl_eval₂ (hom : F →+* E) (affine : E)
    (polynomial : F[X]) (lowerDescending : List F) :
    (lowerDescending.foldl
      (fun p coefficient => p * X + C coefficient) polynomial).eval₂ hom affine =
    (lowerDescending.map hom).foldl
      (fun value coefficient => value * affine + coefficient)
      (polynomial.eval₂ hom affine) := by
  induction lowerDescending generalizing polynomial with
  | nil => rfl
  | cons coefficient rest ih =>
      simp only [List.foldl_cons, List.map_cons]
      rw [ih]
      simp

omit [DecidableEq F] in
theorem polynomial_from_descending_eval₂ (hom : F →+* E)
    (affine : E) (leading : F) (lowerDescending : List F) :
    (polynomialFromDescending leading lowerDescending).eval₂ hom affine =
      ordinaryHorner affine (hom leading) (lowerDescending.map hom) := by
  simpa [polynomialFromDescending, ordinaryHorner] using
    polynomial_foldl_eval₂ hom affine (C leading) lowerDescending

omit [DecidableEq F] in
theorem quotient_kernel_zero_implies_base_changed_root
    (hom : F →+* E) (psi f : F[X]) (x y affine : E)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (X Z : Pair F[X]) (leading : F) (lowerDescending : List F)
    (coordinate : evaluateAtHom hom x y X =
      affine * evaluateAtHom hom x y Z ^ 2)
    (nonzero : evaluateAtHom hom x y Z ≠ 0)
    (vanishes : (quotientKernelAt psi f X Z leading lowerDescending).2 = zero) :
    (polynomialFromDescending leading lowerDescending).eval₂ hom affine = 0 := by
  have evaluated : evaluateAtHom hom x y
      (quotientKernelAt psi f X Z leading lowerDescending).2 =
      (projectiveHorner (evaluateAtHom hom x y X)
        (evaluateAtHom hom x y Z ^ 2)
        (hom leading) (lowerDescending.map hom)).2 := by
    simpa only using congrArg Prod.snd
      (quotient_kernel_at_evaluate hom psi f x y root curveEquation
        X Z leading lowerDescending)
  have zeroValue : evaluateAtHom hom x y
      (quotientKernelAt psi f X Z leading lowerDescending).2 = 0 := by
    rw [vanishes]
    simp [evaluateAtHom, zero]
  rw [evaluated] at zeroValue
  rw [polynomial_from_descending_eval₂]
  exact projective_horner_zero_implies_root
    (evaluateAtHom hom x y X) (evaluateAtHom hom x y Z ^ 2)
    affine (hom leading) (lowerDescending.map hom)
    coordinate (pow_ne_zero _ nonzero) zeroValue

theorem quotient_kernel_zero_implies_low_first_root
    (hom : F →+* E) (psi f : F[X]) (x y affine : E)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = f.eval₂ hom x)
    (X Z : Pair F[X]) (lowerDescending : List F)
    (coordinate : evaluateAtHom hom x y X =
      affine * evaluateAtHom hom x y Z ^ 2)
    (nonzero : evaluateAtHom hom x y Z ≠ 0)
    (vanishes : (quotientKernelAt psi f X Z 1 lowerDescending).2 = zero) :
    (fromCoefficients (lowerDescending.reverse ++ [1]) : F[X]).eval₂
      hom affine = 0 := by
  rw [← polynomial_from_low_first_coefficients (1 : F) lowerDescending]
  exact quotient_kernel_zero_implies_base_changed_root hom psi f
    x y affine root curveEquation X Z 1 lowerDescending
    coordinate nonzero vanishes

end Cryptopals.SEAElkiesKernelBaseChange
