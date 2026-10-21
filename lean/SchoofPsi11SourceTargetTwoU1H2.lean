import SchoofPsi11JacobianSource
import SchoofPsi11SourceTargetData

namespace Cryptopals.SchoofPsi11SourceTargetTwoU1H2
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairScale 2 Cryptopals.SchoofPsi11SourceTargetData.targetU1H2 = Cryptopals.SchoofPsi11SourceTargetData.targetTwoU1H2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceTargetTwoU1H2
