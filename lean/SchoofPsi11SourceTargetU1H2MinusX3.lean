import SchoofPsi11JacobianSource
import SchoofPsi11SourceTargetData

namespace Cryptopals.SchoofPsi11SourceTargetU1H2MinusX3
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairSub Cryptopals.SchoofPsi11SourceTargetData.targetU1H2 Cryptopals.SchoofPsi11SourceTargetData.targetX3 = Cryptopals.SchoofPsi11SourceTargetData.targetU1H2MinusX3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceTargetU1H2MinusX3
