import SEAElkiesProjectiveBaseChange
import SEAElkiesKernelBaseChange
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.BaseChange

set_option autoImplicit false

/-! A checked base-field quotient scalar visit gives a true kernel root
at the corresponding curve point in an arbitrary extension field. -/
namespace Cryptopals.SEAElkiesVisitedKernelBaseChange

open Polynomial
open SchoofPairProjective
open SchoofTorsionRing (cubic fromCoefficients zero evaluateAt)
open SEAElkiesProjectiveBaseChange SEAElkiesKernelBaseChange
open SEAElkiesQuotientKernelCheck
open QuadraticTwistCount WeierstrassCurve.Affine

theorem visited_base_kernel_root
    {F E : Type*} [Field F] [Field E]
    [DecidableEq F] [DecidableEq E]
    (hom : F →+* E) (psi : F[X]) (a b : F) (x y : E)
    [(shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = (cubic a b).eval₂ hom x)
    (onCurve : (shortCurve (hom a) (hom b)).Nonsingular x y)
    (scalar : Nat)
    (checked : VisitedRun psi (cubic a b) a scalar qinfinity qaffineBase)
    (lowerDescending : List F)
    (nonzero : scalar • Point.some x y onCurve ≠ 0)
    (vanishes :
      (let point := qscalePoint psi (cubic a b) a scalar qaffineBase
       (quotientKernelAt psi (cubic a b) point.x point.z
         1 lowerDescending).2 = zero)) :
    (fromCoefficients (lowerDescending.reverse ++ [1]) : F[X]).eval₂ hom
      (Point.xCoord (scalar • Point.some x y onCurve)) = 0 := by
  let point := qscalePoint psi (cubic a b) a scalar qaffineBase
  obtain ⟨outputOnCurve, decoded⟩ :=
    decoded_fieldSpecializeHom_qaffine_scalar_visited hom psi a b x y
      twoNonzero root curveEquation onCurve scalar checked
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

end Cryptopals.SEAElkiesVisitedKernelBaseChange
