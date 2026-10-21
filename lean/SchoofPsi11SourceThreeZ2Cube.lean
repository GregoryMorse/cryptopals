import SchoofPsi11JacobianSource
import SchoofPsi11SourceThreeData

namespace Cryptopals.SchoofPsi11SourceThreeZ2Cube
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11JacobianSource.two.z Cryptopals.SchoofPsi11SourceThreeData.threeZ2Sq = Cryptopals.SchoofPsi11SourceThreeData.threeZ2Cube := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceThreeZ2Cube
