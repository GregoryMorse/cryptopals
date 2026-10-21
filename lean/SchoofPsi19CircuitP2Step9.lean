import SchoofPsi19CircuitP2Data

namespace Cryptopals.SchoofPsi19CircuitP2Step9
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairAdd Cryptopals.SchoofPsi19CircuitP2Data.threeXX Cryptopals.SchoofPsi19CircuitP2Data.az4 = Cryptopals.SchoofPsi19CircuitP2Data.m := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP2Step9
