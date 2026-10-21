import SchoofPsi19CircuitP4Data

namespace Cryptopals.SchoofPsi19CircuitP4Step9
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairAdd Cryptopals.SchoofPsi19CircuitP4Data.threeXX Cryptopals.SchoofPsi19CircuitP4Data.az4 = Cryptopals.SchoofPsi19CircuitP4Data.m := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP4Step9
