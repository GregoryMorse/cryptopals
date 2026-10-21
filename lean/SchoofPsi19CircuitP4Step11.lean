import SchoofPsi19CircuitP4Data

namespace Cryptopals.SchoofPsi19CircuitP4Step11
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairScale 2 Cryptopals.SchoofPsi19CircuitP4Data.s = Cryptopals.SchoofPsi19CircuitP4Data.twoS := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP4Step11
