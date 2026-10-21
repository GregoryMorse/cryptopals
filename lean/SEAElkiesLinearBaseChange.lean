import SEAElkiesProjectiveBaseChange

set_option autoImplicit false

/-! A signed component stores a polynomial root for `y`. Its initial
point is `(X, root(X), 1)`, so its certified scalar run has a different
base point from the unsplit quadratic component. -/
namespace Cryptopals.SEAElkiesLinearBaseChange

open Polynomial SchoofPairProjective
open SchoofTorsionRing (constant one cubic)
open SEAElkiesProjectiveBaseChange

noncomputable def qlinearBase {F : Type*} [Field F] (yRoot : F[X]) :
    RawPoint (K := F) :=
  ⟨constant X, constant yRoot, one⟩

theorem fieldSpecializeHom_qlinearBase
    {F E : Type*} [Field F] [Field E]
    (hom : F →+* E) (x : E) (yRoot : F[X]) :
    fieldSpecializeHom hom x (yRoot.eval₂ hom x) (qlinearBase yRoot) =
      ⟨x, yRoot.eval₂ hom x, 1⟩ := by
  apply SchoofProjective.Point.ext <;>
    simp [fieldSpecializeHom, qlinearBase,
      SEAElkiesKernelBaseChange.evaluateAtHom, constant, one]

theorem fieldSpecializeHom_qlinear_scalar_visited_eq_certified_raw
    {F E : Type*} [Field F] [Field E] [DecidableEq F] [DecidableEq E]
    (hom : F →+* E) (psi : F[X]) (a b : F)
    (x y : E) (yRoot : F[X])
    [(Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (root : psi.eval₂ hom x = 0)
    (signed : y = yRoot.eval₂ hom x)
    (curveEquation : y * y = (cubic a b).eval₂ hom x)
    (onCurve :
      (Cryptopals.QuadraticTwistCount.shortCurve (hom a) (hom b)).Nonsingular x y)
    (scalar : Nat)
    (visited : VisitedRun psi (cubic a b) a scalar qinfinity
      (qlinearBase yRoot)) :
    fieldSpecializeHom hom x y
        (qscalePoint psi (cubic a b) a scalar (qlinearBase yRoot)) =
      (Cryptopals.SchoofProjectiveScale.scale twoNonzero scalar
        (Cryptopals.SchoofProjectiveScale.affineCertified
          (hom a) (hom b) x y onCurve)).raw := by
  apply fieldSpecializeHom_qscalePoint_visited_eq_certified_raw
    hom psi (cubic a b) a b x y twoNonzero root curveEquation
    scalar (qlinearBase yRoot)
    (Cryptopals.SchoofProjectiveScale.affineCertified
      (hom a) (hom b) x y onCurve) ?_ visited
  have base := fieldSpecializeHom_qlinearBase hom x yRoot
  rw [← signed] at base
  simpa [Cryptopals.SchoofProjectiveScale.affineCertified] using base

end Cryptopals.SEAElkiesLinearBaseChange
