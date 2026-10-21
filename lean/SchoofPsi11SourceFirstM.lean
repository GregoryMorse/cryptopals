import SchoofPsi11JacobianSource
import SchoofPsi11SourceData

namespace Cryptopals.SchoofPsi11SourceFirstM
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairAdd (Cryptopals.SchoofPsi11JacobianSource.pairScale 3 Cryptopals.SchoofPsi11SourceData.firstXX) (Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11JacobianSource.curveA (Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11SourceData.firstZ2 Cryptopals.SchoofPsi11SourceData.firstZ2)) = Cryptopals.SchoofPsi11SourceData.firstM := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceFirstM
