import SchoofPsi11JacobianSource
import SchoofPsi11SourceData

namespace Cryptopals.SchoofPsi11SourceFirstDoubleY
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairSub Cryptopals.SchoofPsi11SourceData.firstMX Cryptopals.SchoofPsi11SourceData.firstEightYYYY = Cryptopals.SchoofPsi11SourceData.firstDoubleY := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceFirstDoubleY
