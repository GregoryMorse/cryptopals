import SEAThreeTraceTorsion
import SEAThreePointAddCharacteristic

set_option autoImplicit false

namespace Cryptopals.SEAThreeTraceBridge

open SEAThreeGenericAutomorphism SEAThreeFiniteFrobenius
open SEAThreeFrobeniusPoint

/-- Actual Frobenius characteristic equation, restricted to the
geometric three-torsion of the curve. -/
theorem qTorsion_characteristic
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K) [elliptic : (shortModel a b).toAffine.IsElliptic]
    (x : AddSubgroup.torsionBy
      (shortModel (algebraMap K (Ω K) a)
        (algebraMap K (Ω K) b)).toAffine.Point (3 : ℤ)) :
    let f := pointAddEquiv
      (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
      (qFrobenius K) (qFrobenius_fix K a)
      (qFrobenius_fix K b)
    let ft := f.torsionByCongr 3
    ft (ft x) + Nat.card K • x =
      (shortModel a b).toAffine.frobeniusTrace • ft x := by
  exact torsion_characteristic
    (pointAddEquiv _ _ (qFrobenius K)
      (qFrobenius_fix K a) (qFrobenius_fix K b))
    3 (Nat.card K) (shortModel a b).toAffine.frobeniusTrace
    (qPointAddEquiv_characteristic a b) x

end Cryptopals.SEAThreeTraceBridge
