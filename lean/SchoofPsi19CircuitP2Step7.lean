import SchoofPsi19CircuitP2Data

namespace Cryptopals.SchoofPsi19CircuitP2Step7
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19JacobianSource.curveA Cryptopals.SchoofPsi19CircuitP2Data.z4 = Cryptopals.SchoofPsi19CircuitP2Data.az4 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP2Step7
