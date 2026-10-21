import Mathlib.Tactic

set_option autoImplicit false

/-! Algebra behind the Python/C# `_kernel_at_point` recurrence. Each
iteration multiplies the stored projective power by `Z²` and adds the
next descending coefficient. -/
namespace Cryptopals.SEAElkiesHomogeneousHorner

def projectiveStep {F : Type*} [CommRing F]
    (X Z2 : F) (state : F × F) (coefficient : F) : F × F :=
  let nextPower := state.1 * Z2
  (nextPower, state.2 * X + coefficient * nextPower)

def projectiveHorner {F : Type*} [CommRing F]
    (X Z2 leading : F) (lowerDescending : List F) : F × F :=
  lowerDescending.foldl (projectiveStep X Z2) (1, leading)

def ordinaryHorner {F : Type*} [CommRing F]
    (x leading : F) (lowerDescending : List F) : F :=
  lowerDescending.foldl (fun value coefficient => value * x + coefficient)
    leading

noncomputable def polynomialFromDescending {F : Type*} [CommRing F]
    (leading : F) (lowerDescending : List F) : Polynomial F :=
  lowerDescending.foldl
    (fun polynomial coefficient => polynomial * Polynomial.X + Polynomial.C coefficient)
    (Polynomial.C leading)

private theorem polynomial_foldl_eval
    {F : Type*} [CommRing F] (x : F) (polynomial : Polynomial F)
    (lowerDescending : List F) :
    (lowerDescending.foldl
      (fun p coefficient => p * Polynomial.X + Polynomial.C coefficient)
      polynomial).eval x =
    lowerDescending.foldl (fun value coefficient => value * x + coefficient)
      (polynomial.eval x) := by
  induction lowerDescending generalizing polynomial with
  | nil => rfl
  | cons coefficient rest ih =>
      simp only [List.foldl_cons]
      rw [ih]
      simp

theorem polynomial_from_descending_eval
    {F : Type*} [CommRing F] (x leading : F)
    (lowerDescending : List F) :
    (polynomialFromDescending leading lowerDescending).eval x =
      ordinaryHorner x leading lowerDescending := by
  simpa [polynomialFromDescending, ordinaryHorner] using
    polynomial_foldl_eval x (Polynomial.C leading) lowerDescending

theorem projective_step_scaled
    {F : Type*} [CommRing F] (X Z2 x power value coefficient : F)
    (coordinate : X = x * Z2) :
    projectiveStep X Z2 (power, power * value) coefficient =
      (power * Z2, (power * Z2) * (value * x + coefficient)) := by
  simp only [projectiveStep, coordinate]
  congr 1
  ring

theorem projective_foldl_scaled
    {F : Type*} [CommRing F] (lowerDescending : List F)
    (X Z2 x power value : F) (coordinate : X = x * Z2) :
    lowerDescending.foldl (projectiveStep X Z2) (power, power * value) =
      (power * Z2 ^ lowerDescending.length,
        (power * Z2 ^ lowerDescending.length) *
          ordinaryHorner x value lowerDescending) := by
  induction lowerDescending generalizing power value with
  | nil => simp [ordinaryHorner]
  | cons coefficient rest ih =>
      simp only [List.foldl_cons, List.length_cons]
      rw [projective_step_scaled X Z2 x power value coefficient coordinate]
      rw [ih (power * Z2) (value * x + coefficient)]
      simp only [ordinaryHorner, List.foldl_cons]
      have hfun :
          (fun value coefficient : F => value * x + coefficient) =
            (fun value coefficient : F => x * value + coefficient) := by
        funext value coefficient
        rw [mul_comm]
      rw [hfun]
      ext <;> ring_nf

theorem projective_horner_zero_implies_root
    {F : Type*} [Field F] (X Z2 x leading : F)
    (lowerDescending : List F) (coordinate : X = x * Z2)
    (nonzero : Z2 ≠ 0)
    (vanishes : (projectiveHorner X Z2 leading lowerDescending).2 = 0) :
    ordinaryHorner x leading lowerDescending = 0 := by
  have h := projective_foldl_scaled lowerDescending X Z2 x 1 leading coordinate
  have hvalue := congrArg Prod.snd h
  simp only [projectiveHorner, one_mul] at vanishes hvalue
  rw [hvalue] at vanishes
  exact (mul_eq_zero.mp vanishes).resolve_left (pow_ne_zero _ nonzero)

theorem projective_horner_zero_implies_polynomial_root
    {F : Type*} [Field F] (X Z2 x leading : F)
    (lowerDescending : List F) (coordinate : X = x * Z2)
    (nonzero : Z2 ≠ 0)
    (vanishes : (projectiveHorner X Z2 leading lowerDescending).2 = 0) :
    (polynomialFromDescending leading lowerDescending).eval x = 0 := by
  rw [polynomial_from_descending_eval]
  exact projective_horner_zero_implies_root X Z2 x leading lowerDescending
    coordinate nonzero vanishes

end Cryptopals.SEAElkiesHomogeneousHorner
