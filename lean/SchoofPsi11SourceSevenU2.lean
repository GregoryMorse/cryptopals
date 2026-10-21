import SchoofPsi11JacobianSource
import SchoofPsi11SourceSevenData

namespace Cryptopals.SchoofPsi11SourceSevenU2
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11JacobianSource.four.x Cryptopals.SchoofPsi11SourceSevenData.sevenZ1Sq = Cryptopals.SchoofPsi11SourceSevenData.sevenU2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceSevenU2
