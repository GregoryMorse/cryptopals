import SchoofPsi13ScalarData

namespace Cryptopals.SchoofPsi13ScalarThree
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi13JacobianSource.sourceAddDistinct Cryptopals.SchoofPsi13ScalarData.origin Cryptopals.SchoofPsi13ScalarData.two = Cryptopals.SchoofPsi13ScalarData.three := by
  apply Cryptopals.SchoofProjective.Point.ext <;>
    apply Cryptopals.SchoofTorsionRing.Pair.ext <;>
    decide +kernel

end Cryptopals.SchoofPsi13ScalarThree
