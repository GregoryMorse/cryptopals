import SchoofPsi19CircuitP4Data

namespace Cryptopals.SchoofPsi19CircuitP4Step8
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairScale 3 Cryptopals.SchoofPsi19CircuitP4Data.xx = Cryptopals.SchoofPsi19CircuitP4Data.threeXX := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP4Step8
