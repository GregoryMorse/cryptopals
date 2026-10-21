import Mathlib.Algebra.Polynomial.RingDivision

set_option autoImplicit false

/-! The low-first Horner composition used in both general Atkin hosts.
Every step is reduced modulo the monic fiber. At a genuine fiber root the
reductions disappear, leaving ordinary polynomial composition. -/
namespace Cryptopals.SEAAtkinComposition

open Polynomial

noncomputable def fromCoefficients {F : Type*} [Semiring F] : List F → F[X]
  | [] => 0
  | c :: tail => C c + X * fromCoefficients tail

noncomputable def composeReduced {F : Type*} [CommRing F] (fiber value : F[X]) :
    List F → F[X]
  | [] => 0
  | c :: tail =>
      (composeReduced fiber value tail * value + C c) %ₘ fiber

noncomputable def composeMod {F : Type*} [CommRing F]
    (fiber polynomial value : F[X]) : F[X] :=
  (polynomial.comp value) %ₘ fiber

theorem compose_reduced_at_root {F K : Type*} [CommRing F]
    [CommRing K] [Algebra F K]
    (fiber value : F[X]) (coefficients : List F) (root : K)
    (rootOfFiber : aeval root fiber = 0) :
    aeval root (composeReduced fiber value coefficients) =
      aeval (aeval root value) (fromCoefficients coefficients) := by
  induction coefficients with
  | nil => simp [composeReduced, fromCoefficients]
  | cons coefficient tail ih =>
      change aeval root
        ((composeReduced fiber value tail * value + C coefficient) %ₘ fiber) =
        aeval (aeval root value)
          (C coefficient + X * fromCoefficients tail)
      rw [aeval_modByMonic_eq_self_of_root rootOfFiber]
      simp only [map_add, map_mul, aeval_C, aeval_X, ih]
      simp only [mul_comm]
      exact add_comm _ _

theorem compose_reduced_agrees_with_polynomial_comp_at_root
    {F K : Type*} [CommRing F] [CommRing K] [Algebra F K]
    (fiber value : F[X]) (coefficients : List F) (root : K)
    (rootOfFiber : aeval root fiber = 0) :
    aeval root (composeReduced fiber value coefficients) =
      aeval root ((fromCoefficients coefficients).comp value) := by
  rw [compose_reduced_at_root fiber value coefficients root rootOfFiber,
    aeval_comp]

theorem compose_mod_at_root {F K : Type*} [CommRing F]
    [CommRing K] [Algebra F K]
    (fiber polynomial value : F[X]) (root : K)
    (rootOfFiber : aeval root fiber = 0) :
    aeval root (composeMod fiber polynomial value) =
      aeval (aeval root value) polynomial := by
  rw [composeMod, aeval_modByMonic_eq_self_of_root rootOfFiber,
    aeval_comp]

theorem compose_reduced_agrees_with_compose_mod_at_root
    {F K : Type*} [CommRing F] [CommRing K] [Algebra F K]
    (fiber value : F[X]) (coefficients : List F) (root : K)
    (rootOfFiber : aeval root fiber = 0) :
    aeval root (composeReduced fiber value coefficients) =
      aeval root (composeMod fiber (fromCoefficients coefficients) value) := by
  rw [compose_reduced_at_root fiber value coefficients root rootOfFiber,
    compose_mod_at_root fiber (fromCoefficients coefficients) value root rootOfFiber]

end Cryptopals.SEAAtkinComposition
