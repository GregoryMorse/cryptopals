import SchoofPsi19CircuitP2Data

namespace Cryptopals.SchoofPsi19CircuitP2Step13
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairSub Cryptopals.SchoofPsi19CircuitP2Data.s Cryptopals.SchoofPsi19CircuitP2Data.x3 = Cryptopals.SchoofPsi19CircuitP2Data.sx3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP2Step13
