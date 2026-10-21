import SchoofPsi19CircuitP8Data

namespace Cryptopals.SchoofPsi19CircuitP8Step16
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairSub Cryptopals.SchoofPsi19CircuitP8Data.mx Cryptopals.SchoofPsi19CircuitP8Data.eightYYYY = Cryptopals.SchoofPsi19CircuitP8Data.y3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP8Step16
