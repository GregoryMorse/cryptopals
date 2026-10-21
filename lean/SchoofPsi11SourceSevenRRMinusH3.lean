import SchoofPsi11JacobianSource
import SchoofPsi11SourceSevenData

namespace Cryptopals.SchoofPsi11SourceSevenRRMinusH3
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairSub Cryptopals.SchoofPsi11SourceSevenData.sevenRR Cryptopals.SchoofPsi11SourceSevenData.sevenH3 = Cryptopals.SchoofPsi11SourceSevenData.sevenRRMinusH3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceSevenRRMinusH3
