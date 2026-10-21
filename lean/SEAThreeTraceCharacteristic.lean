import SEAThreeTraceBridge

set_option autoImplicit false

namespace Cryptopals.SEAThreeTraceBridge

open SEAThreeGenericAutomorphism SEAThreeFiniteFrobenius
open SEAThreeFrobeniusPoint SEAThreeProjectiveMatrixAction
open WeierstrassCurve.Affine

/-- The geometric point action satisfies the actual finite-field
characteristic equation. Its trace is the cardinality defect of the
base curve, rather than a number asserted by a candidate scan. -/
theorem qPointMap_characteristic
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K) [elliptic : (shortModel a b).toAffine.IsElliptic]
    (P : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).toAffine.Point) :
    let f := SEAThreeFrobeniusPoint.pointMap
      (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
      (qFrobenius K) (qFrobenius_fix K a)
      (qFrobenius_fix K b)
    f (f P) + Nat.card K • P =
      (shortModel a b).toAffine.frobeniusTrace • f P := by
  let same := shortModel_baseChange (F := Ω K) a b
  let f := SEAThreeFrobeniusPoint.pointMap
    (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
    (qFrobenius K) (qFrobenius_fix K a)
    (qFrobenius_fix K b)
  let phi := FiniteField.frobeniusAlgHom K (Ω K)
  have hmap (Q : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).toAffine.Point) :
      Point.map phi ((castPoint same).symm Q) =
        (castPoint same).symm (f Q) := by
    have h := congrArg (castPoint same).symm
      (qPointMap_eq_frobenius a b Q)
    simpa only [AddEquiv.symm_apply_apply, phi, f] using h
  have h := congrArg (castPoint same)
    (SchoofGeneralFrobenius.coordinate_characteristic
      (shortModel a b).toAffine ((castPoint same).symm P))
  simp only [map_add, map_nsmul, map_zsmul,
    AddEquiv.apply_symm_apply] at h
  rw [hmap P, hmap (f P)] at h
  simpa only [AddEquiv.apply_symm_apply] using h

end Cryptopals.SEAThreeTraceBridge

