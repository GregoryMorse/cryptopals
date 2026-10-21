import SchoofPsi19CircuitP8Data

namespace Cryptopals.SchoofPsi19CircuitP8Step6
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19CircuitP8Data.z2 Cryptopals.SchoofPsi19CircuitP8Data.z2 = Cryptopals.SchoofPsi19CircuitP8Data.z4 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP8Step6
