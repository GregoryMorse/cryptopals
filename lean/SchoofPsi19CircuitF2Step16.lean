import SchoofPsi19CircuitF2Data

namespace Cryptopals.SchoofPsi19CircuitF2Step16
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairSub Cryptopals.SchoofPsi19CircuitF2Data.mx Cryptopals.SchoofPsi19CircuitF2Data.eightYYYY = Cryptopals.SchoofPsi19CircuitF2Data.y3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitF2Step16
