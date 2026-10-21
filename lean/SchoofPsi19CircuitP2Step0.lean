import SchoofPsi19CircuitP2Data

namespace Cryptopals.SchoofPsi19CircuitP2Step0
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19JacobianSource.origin.x Cryptopals.SchoofPsi19JacobianSource.origin.x = Cryptopals.SchoofPsi19CircuitP2Data.xx := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP2Step0
