import SchoofPsi11JacobianSource
import SchoofPsi11SourceTargetData

namespace Cryptopals.SchoofPsi11SourceTargetS1H3
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11SourceTargetData.targetS1 Cryptopals.SchoofPsi11SourceTargetData.targetH3 = Cryptopals.SchoofPsi11SourceTargetData.targetS1H3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceTargetS1H3
