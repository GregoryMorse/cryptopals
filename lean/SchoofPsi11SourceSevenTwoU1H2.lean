import SchoofPsi11JacobianSource
import SchoofPsi11SourceSevenData

namespace Cryptopals.SchoofPsi11SourceSevenTwoU1H2
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairScale 2 Cryptopals.SchoofPsi11SourceSevenData.sevenU1H2 = Cryptopals.SchoofPsi11SourceSevenData.sevenTwoU1H2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceSevenTwoU1H2
