import SchoofPsi11JacobianSource
import SchoofPsi11SourceThreeData

namespace Cryptopals.SchoofPsi11SourceThreeZ1Cube
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11JacobianSource.origin.z Cryptopals.SchoofPsi11SourceThreeData.threeZ1Sq = Cryptopals.SchoofPsi11SourceThreeData.threeZ1Cube := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceThreeZ1Cube
