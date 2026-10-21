import SchoofPsi11JacobianSource
import SchoofPsi11SourceTargetData

namespace Cryptopals.SchoofPsi11SourceTargetZ1Cube
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11JacobianSource.second.z Cryptopals.SchoofPsi11SourceTargetData.targetZ1Sq = Cryptopals.SchoofPsi11SourceTargetData.targetZ1Cube := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceTargetZ1Cube
