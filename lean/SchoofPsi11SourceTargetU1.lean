import SchoofPsi11JacobianSource
import SchoofPsi11SourceTargetData

namespace Cryptopals.SchoofPsi11SourceTargetU1
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11JacobianSource.second.x Cryptopals.SchoofPsi11SourceTargetData.targetZ2Sq = Cryptopals.SchoofPsi11SourceTargetData.targetU1 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceTargetU1
