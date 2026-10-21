import SchoofPsi11JacobianSource
import SchoofPsi11SourceTargetData

namespace Cryptopals.SchoofPsi11SourceTargetX3
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairSub Cryptopals.SchoofPsi11SourceTargetData.targetRRMinusH3 Cryptopals.SchoofPsi11SourceTargetData.targetTwoU1H2 = Cryptopals.SchoofPsi11SourceTargetData.targetX3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceTargetX3
