import SEAThreeTraceCharacteristic

set_option autoImplicit false

namespace Cryptopals.SEAThreeTraceBridge

open SEAThreeGenericAutomorphism SEAThreeFiniteFrobenius
open SEAThreeFrobeniusPoint

/-- The additive equivalence used for the geometric line action obeys
the base curve's actual Frobenius characteristic equation. -/
theorem qPointAddEquiv_characteristic
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K) [elliptic : (shortModel a b).toAffine.IsElliptic]
    (P : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).toAffine.Point) :
    let f := pointAddEquiv
      (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
      (qFrobenius K) (qFrobenius_fix K a)
      (qFrobenius_fix K b)
    f (f P) + Nat.card K • P =
      (shortModel a b).toAffine.frobeniusTrace • f P := by
  exact qPointMap_characteristic a b P

end Cryptopals.SEAThreeTraceBridge
