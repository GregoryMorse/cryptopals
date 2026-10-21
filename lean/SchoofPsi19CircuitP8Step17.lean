import SchoofPsi19CircuitP8Data

namespace Cryptopals.SchoofPsi19CircuitP8Step17
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19ScalarData.p4.y Cryptopals.SchoofPsi19ScalarData.p4.z = Cryptopals.SchoofPsi19CircuitP8Data.yz := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP8Step17
