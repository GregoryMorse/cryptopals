import SchoofPsi13ScalarData

namespace Cryptopals.SchoofPsi13ScalarFour
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi13JacobianSource.sourceDouble Cryptopals.SchoofPsi13JacobianSource.curveA Cryptopals.SchoofPsi13ScalarData.two = Cryptopals.SchoofPsi13ScalarData.four := by
  apply Cryptopals.SchoofProjective.Point.ext <;>
    apply Cryptopals.SchoofTorsionRing.Pair.ext <;>
    decide +kernel

end Cryptopals.SchoofPsi13ScalarFour
