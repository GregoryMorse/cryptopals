import SchoofPsi11JacobianSource
import SchoofPsi11SourceThreeData

namespace Cryptopals.SchoofPsi11SourceThreeU1H2
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11SourceThreeData.threeU1 Cryptopals.SchoofPsi11SourceThreeData.threeH2 = Cryptopals.SchoofPsi11SourceThreeData.threeU1H2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceThreeU1H2
