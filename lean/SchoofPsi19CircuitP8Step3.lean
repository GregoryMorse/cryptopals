import SchoofPsi19CircuitP8Data

namespace Cryptopals.SchoofPsi19CircuitP8Step3
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19ScalarData.p4.x Cryptopals.SchoofPsi19CircuitP8Data.yy = Cryptopals.SchoofPsi19CircuitP8Data.xyy := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP8Step3
