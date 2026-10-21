import SchoofPsi11JacobianSource
import SchoofPsi11SourceData

namespace Cryptopals.SchoofPsi11SourceTwoYY
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11JacobianSource.two.y Cryptopals.SchoofPsi11JacobianSource.two.y = Cryptopals.SchoofPsi11SourceData.twoYY := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceTwoYY
