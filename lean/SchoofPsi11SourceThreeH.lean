import SchoofPsi11JacobianSource
import SchoofPsi11SourceThreeData

namespace Cryptopals.SchoofPsi11SourceThreeH
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairSub Cryptopals.SchoofPsi11SourceThreeData.threeU2 Cryptopals.SchoofPsi11SourceThreeData.threeU1 = Cryptopals.SchoofPsi11SourceThreeData.threeH := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceThreeH
