import SchoofPsi19CircuitP8Data

namespace Cryptopals.SchoofPsi19CircuitP8Step18
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairScale 2 Cryptopals.SchoofPsi19CircuitP8Data.yz = Cryptopals.SchoofPsi19CircuitP8Data.z3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP8Step18
