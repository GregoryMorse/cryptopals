import SchoofPsi11JacobianSource
import SchoofPsi11SourceThreeData

namespace Cryptopals.SchoofPsi11SourceThreeU1H2MinusX3
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairSub Cryptopals.SchoofPsi11SourceThreeData.threeU1H2 Cryptopals.SchoofPsi11SourceThreeData.threeX3 = Cryptopals.SchoofPsi11SourceThreeData.threeU1H2MinusX3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceThreeU1H2MinusX3
