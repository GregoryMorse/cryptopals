import SEAThreeMatrixDefinition
import SEAThreeTraceTorsion
import SEAThreePointAddCharacteristic

set_option autoImplicit false

namespace Cryptopals.SEAThreeTraceBridge

open SEAThreeGenericAutomorphism SEAThreeFiniteFrobenius
open SEAThreeFrobeniusPoint SEAThreeProjectiveMatrixAction
open SEAThreeEtaIndexedNorm

/-- The named level-three eta matrix satisfies the actual curve's
Frobenius characteristic equation. -/
theorem qCoordinateFrobenius_characteristic
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [baseElliptic : (shortModel a b).IsElliptic]
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (three : (3 : Ω K) ≠ 0)
    (v : ZMod 3 × ZMod 3) :
    qCoordinateFrobenius a b three
        (qCoordinateFrobenius a b three v) +
      (Nat.card K : ZMod 3) • v =
      ((shortModel a b).toAffine.frobeniusTrace : ZMod 3) •
        qCoordinateFrobenius a b three v := by
  rw [qCoordinateFrobenius_eq_conjugated a b three]
  exact coordinate_characteristic_from_torsion
    (pointAddEquiv
      (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
      (qFrobenius K) (qFrobenius_fix K a) (qFrobenius_fix K b))
    (chosenTorsionBasis
      (algebraMap K (Ω K) a) (algebraMap K (Ω K) b) three)
    (Nat.card K) (shortModel a b).toAffine.frobeniusTrace
    (qPointAddEquiv_characteristic a b) v

end Cryptopals.SEAThreeTraceBridge
