import SchoofPsi11JacobianSource
import SchoofPsi11SourceSevenData

namespace Cryptopals.SchoofPsi11SourceSevenHZ1
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked :
    Cryptopals.SchoofPsi11JacobianSource.pairMul Cryptopals.SchoofPsi11SourceSevenData.sevenH Cryptopals.SchoofPsi11JacobianSource.three.z = Cryptopals.SchoofPsi11SourceSevenData.sevenHZ1 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi11SourceSevenHZ1
