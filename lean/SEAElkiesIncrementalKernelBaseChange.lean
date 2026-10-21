import SEAElkiesIncrementalBaseChange
import SEAElkiesKernelBaseChange
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.BaseChange

set_option autoImplicit false

/-! A successful kernel Horner check at the host's incrementally updated
`current` point gives a root at the corresponding true curve multiple. -/
namespace Cryptopals.SEAElkiesIncrementalKernelBaseChange

open Polynomial SchoofPairProjective
open SchoofTorsionRing (cubic fromCoefficients zero evaluateAt)
open SEAElkiesIncrementalBaseChange SEAElkiesProjectiveBaseChange
open SEAElkiesKernelBaseChange SEAElkiesQuotientKernelCheck
open QuadraticTwistCount WeierstrassCurve.Affine

theorem visited_incremental_kernel_root
    {F E : Type*} [Field F] [Field E]
    [DecidableEq F] [DecidableEq E]
    (hom : F →+* E) (psi : F[X]) (a b : F) (x y : E)
    [(shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (root : psi.eval₂ hom x = 0)
    (curveEquation : y * y = (cubic a b).eval₂ hom x)
    (onCurve : (shortCurve (hom a) (hom b)).Nonsingular x y)
    (base : RawPoint (K := F))
    (baseMeaning : fieldSpecializeHom hom x y base =
      (Cryptopals.SchoofProjectiveScale.affineCertified
        (hom a) (hom b) x y onCurve).raw)
    (steps : Nat)
    (visited : VisitedIncremental psi (cubic a b) a base steps)
    (lowerDescending : List F)
    (nonzero : (steps + 1) • Point.some x y onCurve ≠ 0)
    (vanishes :
      (let point := qincrement psi (cubic a b) a base steps;
       (quotientKernelAt psi (cubic a b) point.x point.z
         1 lowerDescending).2 = zero)) :
    (fromCoefficients (lowerDescending.reverse ++ [1]) : F[X]).eval₂ hom
      (Point.xCoord ((steps + 1) • Point.some x y onCurve)) = 0 := by
  let point := qincrement psi (cubic a b) a base steps
  let certifiedBase := Cryptopals.SchoofProjectiveScale.affineCertified
    (hom a) (hom b) x y onCurve
  let result := certifiedIncrement (hom a) (hom b) twoNonzero
    certifiedBase steps
  have rawEq : fieldSpecializeHom hom x y point = result.raw :=
    fieldSpecializeHom_qincrement_visited hom psi (cubic a b)
      a b x y twoNonzero root curveEquation base certifiedBase
      baseMeaning steps visited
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
        (steps + 1) • Point.some x y onCurve := by
    have hdecoded : Cryptopals.SchoofProjectiveScale.decoded result =
        (steps + 1) • Point.some x y onCurve := by
      simpa [result, certifiedBase,
        Cryptopals.SchoofProjectiveScale.decoded_affineCertified] using
        (decoded_certifiedIncrement (hom a) (hom b) twoNonzero
          certifiedBase steps)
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
  have abscissa : Point.xCoord ((steps + 1) • Point.some x y onCurve) =
      evaluateAtHom hom x y point.x / evaluateAtHom hom x y point.z ^ 2 := by
    rw [← decoded]
    simp [SchoofProjectiveGroup.decode, fieldSpecializeHom,
      point, finite]
  have coordinate : evaluateAtHom hom x y point.x =
      Point.xCoord ((steps + 1) • Point.some x y onCurve) *
        evaluateAtHom hom x y point.z ^ 2 := by
    rw [abscissa]
    have finitePoint : evaluateAtHom hom x y point.z ≠ 0 := finite
    field_simp [finitePoint]
  exact quotient_kernel_zero_implies_low_first_root hom psi (cubic a b)
    x y (Point.xCoord ((steps + 1) • Point.some x y onCurve)) root
    curveEquation point.x point.z lowerDescending
    coordinate finite vanishes

end Cryptopals.SEAElkiesIncrementalKernelBaseChange
