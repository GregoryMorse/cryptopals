import SEAElkiesLinearBaseChange
import SEAElkiesKernelBaseChange
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.BaseChange

set_option autoImplicit false

/-! A zero quotient-kernel check on a signed linear component reaches
the actual scalar multiple at its selected extension-field curve point. -/
namespace Cryptopals.SEAElkiesLinearKernelBaseChange

open Polynomial
open SchoofPairProjective
open SchoofTorsionRing (cubic fromCoefficients zero evaluateAt)
open SEAElkiesProjectiveBaseChange SEAElkiesKernelBaseChange
open SEAElkiesLinearBaseChange SEAElkiesQuotientKernelCheck
open QuadraticTwistCount WeierstrassCurve.Affine

theorem visited_linear_kernel_root
    {F E : Type*} [Field F] [Field E]
    [DecidableEq F] [DecidableEq E]
    (hom : F →+* E) (psi : F[X]) (a b : F) (x y : E)
    (yRoot : F[X])
    [(shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (root : psi.eval₂ hom x = 0)
    (signed : y = yRoot.eval₂ hom x)
    (curveEquation : y * y = (cubic a b).eval₂ hom x)
    (onCurve : (shortCurve (hom a) (hom b)).Nonsingular x y)
    (scalar : Nat)
    (visited : VisitedRun psi (cubic a b) a scalar qinfinity
      (qlinearBase yRoot))
    (lowerDescending : List F)
    (nonzero : scalar • Point.some x y onCurve ≠ 0)
    (vanishes :
      (let point := qscalePoint psi (cubic a b) a scalar (qlinearBase yRoot)
       (quotientKernelAt psi (cubic a b) point.x point.z
         1 lowerDescending).2 = zero)) :
    (fromCoefficients (lowerDescending.reverse ++ [1]) : F[X]).eval₂ hom
      (Point.xCoord (scalar • Point.some x y onCurve)) = 0 := by
  let point := qscalePoint psi (cubic a b) a scalar (qlinearBase yRoot)
  let result := Cryptopals.SchoofProjectiveScale.scale twoNonzero scalar
    (Cryptopals.SchoofProjectiveScale.affineCertified
      (hom a) (hom b) x y onCurve)
  have rawEq : fieldSpecializeHom hom x y point = result.raw :=
    fieldSpecializeHom_qlinear_scalar_visited_eq_certified_raw
      hom psi a b x y yRoot twoNonzero root signed curveEquation
      onCurve scalar visited
  have outputOnCurve : ∀ _h : (fieldSpecializeHom hom x y point).z ≠ 0,
      (shortCurve (hom a) (hom b)).Nonsingular
        ((fieldSpecializeHom hom x y point).x /
          (fieldSpecializeHom hom x y point).z ^ 2)
        ((fieldSpecializeHom hom x y point).y /
          (fieldSpecializeHom hom x y point).z ^ 3) := by
    rw [rawEq]
    exact result.onCurve
  have decoded : SchoofProjectiveGroup.decode (hom a) (hom b)
      (fieldSpecializeHom hom x y point) outputOnCurve =
        scalar • Point.some x y onCurve := by
    have hdecoded : Cryptopals.SchoofProjectiveScale.decoded result =
        scalar • Point.some x y onCurve := by
      simpa [result,
        Cryptopals.SchoofProjectiveScale.decoded_affineCertified] using
        (Cryptopals.SchoofProjectiveScale.decoded_scale twoNonzero scalar
          (Cryptopals.SchoofProjectiveScale.affineCertified
            (hom a) (hom b) x y onCurve))
    simpa only [rawEq, Cryptopals.SchoofProjectiveScale.decoded]
      using hdecoded
  have finite : evaluateAtHom hom x y point.z ≠ 0 := by
    intro zeroZ
    have decodedZero :
        SchoofProjectiveGroup.decode (hom a) (hom b)
          (fieldSpecializeHom hom x y point) outputOnCurve = 0 := by
      simp [SchoofProjectiveGroup.decode, fieldSpecializeHom,
        point, zeroZ]
    exact nonzero (decoded.symm.trans decodedZero)
  have abscissa : Point.xCoord (scalar • Point.some x y onCurve) =
      evaluateAtHom hom x y point.x / evaluateAtHom hom x y point.z ^ 2 := by
    rw [← decoded]
    simp [SchoofProjectiveGroup.decode, fieldSpecializeHom,
      point, finite]
  have coordinate : evaluateAtHom hom x y point.x =
      Point.xCoord (scalar • Point.some x y onCurve) *
        evaluateAtHom hom x y point.z ^ 2 := by
    rw [abscissa]
    have finitePoint : evaluateAtHom hom x y point.z ≠ 0 := finite
    field_simp [finitePoint]
  exact quotient_kernel_zero_implies_low_first_root hom psi (cubic a b)
    x y (Point.xCoord (scalar • Point.some x y onCurve)) root
    curveEquation point.x point.z lowerDescending
    coordinate finite vanishes

end Cryptopals.SEAElkiesLinearKernelBaseChange
