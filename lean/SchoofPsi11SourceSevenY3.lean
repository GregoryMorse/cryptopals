import SchoofPsi11JacobianSource
import SchoofPsi11SourceSevenData

namespace Cryptopals.SchoofPsi11SourceSevenY3
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairSub Cryptopals.SchoofPsi11SourceSevenData.sevenRTimes Cryptopals.SchoofPsi11SourceSevenData.sevenS1H3 = Cryptopals.SchoofPsi11SourceSevenData.sevenY3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceSevenY3
