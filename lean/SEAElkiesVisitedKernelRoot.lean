import SEAElkiesQuotientKernelCheck
import SchoofPairProjective
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.BaseChange

set_option autoImplicit false

/-! Compose the host-shaped quotient Horner check with the existing
certified scalar-loop interpretation at an individual torsion root. -/
namespace Cryptopals.SEAElkiesVisitedKernelRoot

open Polynomial SchoofPairProjective
open SchoofTorsionRing (cubic evaluateAt fromCoefficients zero)
open SEAElkiesQuotientKernelCheck
open QuadraticTwistCount WeierstrassCurve.Affine

theorem visited_scalar_kernel_root
    {K : Type*} [Field K] [DecidableEq K]
    (psi : K[X]) (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : psi.eval x = 0)
    (curveEquation : y * y = (cubic a b).eval x)
    (onCurve : (shortCurve a b).Nonsingular x y)
    (scalar : Nat) (point : RawPoint (K := K))
    (pointMeaning : point = qscalePoint psi (cubic a b) a scalar qaffineBase)
    (checked : RunCertificates psi (cubic a b) a scalar qinfinity qaffineBase)
    (lowerDescending : List K)
    (finite : evaluateAt x y point.z ≠ 0)
    (vanishes : (quotientKernelAt psi (cubic a b) point.x point.z
      1 lowerDescending).2 = zero) :
    (fromCoefficients (lowerDescending.reverse ++ [1]) : K[X]).eval
      (Point.xCoord (scalar • Point.some x y onCurve)) = 0 := by
  subst point
  let point : RawPoint (K := K) :=
    qscalePoint psi (cubic a b) a scalar qaffineBase
  obtain ⟨outputOnCurve, decoded⟩ :=
    decoded_fieldSpecialize_qscalePoint psi (cubic a b) a b x y
      twoNonzero root curveEquation scalar qaffineBase
      (SchoofProjectiveScale.affineCertified a b x y onCurve)
      (by simp [fieldSpecialize_qaffineBase,
        SchoofProjectiveScale.affineCertified]) checked
  have abscissa :
      Point.xCoord (scalar • Point.some x y onCurve) =
        evaluateAt x y point.x / evaluateAt x y point.z ^ 2 := by
    rw [← SchoofProjectiveScale.decoded_affineCertified a b x y onCurve]
    rw [← decoded]
    simp [SchoofProjectiveGroup.decode, fieldSpecialize, finite, point]
  have coordinate : evaluateAt x y point.x =
      Point.xCoord (scalar • Point.some x y onCurve) *
        evaluateAt x y point.z ^ 2 := by
    rw [abscissa]
    have finitePoint : evaluateAt x y point.z ≠ 0 := finite
    field_simp [finitePoint]
  rw [← polynomial_from_low_first_coefficients (1 : K) lowerDescending]
  exact quotient_kernel_zero_implies_root psi (cubic a b) x y
    (Point.xCoord (scalar • Point.some x y onCurve)) root curveEquation
    point.x point.z 1 lowerDescending coordinate finite vanishes

theorem visited_scalar_nonzero_z
    {K : Type*} [Field K] [DecidableEq K]
    (psi : K[X]) (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : psi.eval x = 0)
    (curveEquation : y * y = (cubic a b).eval x)
    (onCurve : (shortCurve a b).Nonsingular x y)
    (scalar : Nat)
    (checked : RunCertificates psi (cubic a b) a scalar qinfinity qaffineBase)
    (nonzero : scalar • Point.some x y onCurve ≠ 0) :
    evaluateAt x y
      (qscalePoint psi (cubic a b) a scalar qaffineBase).z ≠ 0 := by
  obtain ⟨outputOnCurve, decoded⟩ :=
    decoded_fieldSpecialize_qscalePoint psi (cubic a b) a b x y
      twoNonzero root curveEquation scalar qaffineBase
      (SchoofProjectiveScale.affineCertified a b x y onCurve)
      (by simp [fieldSpecialize_qaffineBase,
        SchoofProjectiveScale.affineCertified]) checked
  rw [SchoofProjectiveScale.decoded_affineCertified] at decoded
  intro zeroZ
  have decodedZero :
      SchoofProjectiveGroup.decode a b
        (fieldSpecialize x y
          (qscalePoint psi (cubic a b) a scalar qaffineBase))
        outputOnCurve = 0 := by
    simp [SchoofProjectiveGroup.decode, fieldSpecialize, zeroZ]
  exact nonzero (decoded.symm.trans decodedZero)

theorem visited_scalar_kernel_root_of_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (psi : K[X]) (a b x y : K)
    [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : psi.eval x = 0)
    (curveEquation : y * y = (cubic a b).eval x)
    (onCurve : (shortCurve a b).Nonsingular x y)
    (scalar : Nat) (point : RawPoint (K := K))
    (pointMeaning : point = qscalePoint psi (cubic a b) a scalar qaffineBase)
    (checked : RunCertificates psi (cubic a b) a scalar qinfinity qaffineBase)
    (lowerDescending : List K)
    (nonzero : scalar • Point.some x y onCurve ≠ 0)
    (vanishes : (quotientKernelAt psi (cubic a b) point.x point.z
      1 lowerDescending).2 = zero) :
    (fromCoefficients (lowerDescending.reverse ++ [1]) : K[X]).eval
      (Point.xCoord (scalar • Point.some x y onCurve)) = 0 := by
  apply visited_scalar_kernel_root psi a b x y twoNonzero root curveEquation
    onCurve scalar point pointMeaning checked lowerDescending
  · rw [pointMeaning]
    exact visited_scalar_nonzero_z psi a b x y twoNonzero root
      curveEquation onCurve scalar checked nonzero
  · exact vanishes

end Cryptopals.SEAElkiesVisitedKernelRoot
