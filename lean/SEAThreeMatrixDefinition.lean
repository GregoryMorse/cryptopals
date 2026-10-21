import SEAThreeActualTorsionCharacteristic

set_option autoImplicit false

namespace Cryptopals.SEAThreeTraceBridge

open SEAThreeGenericAutomorphism SEAThreeFiniteFrobenius
open SEAThreeFrobeniusPoint SEAThreeProjectiveMatrixAction
open SEAThreeEtaIndexedNorm

/-- Expand the finite-field eta matrix only once, at an opaque theorem
boundary, into the additive point action in its chosen torsion basis. -/
theorem qCoordinateFrobenius_eq_conjugated
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (three : (3 : Ω K) ≠ 0) :
    qCoordinateFrobenius a b three =
      (((chosenTorsionBasis
        (algebraMap K (Ω K) a) (algebraMap K (Ω K) b) three).symm.trans
          ((pointAddEquiv
            (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
            (qFrobenius K) (qFrobenius_fix K a)
            (qFrobenius_fix K b)).torsionByCongr 3)).trans
        (chosenTorsionBasis
          (algebraMap K (Ω K) a) (algebraMap K (Ω K) b) three)) := rfl

end Cryptopals.SEAThreeTraceBridge
