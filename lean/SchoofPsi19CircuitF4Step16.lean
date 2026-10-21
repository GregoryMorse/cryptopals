import SchoofPsi19CircuitF4Data

namespace Cryptopals.SchoofPsi19CircuitF4Step16
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairSub Cryptopals.SchoofPsi19CircuitF4Data.mx Cryptopals.SchoofPsi19CircuitF4Data.eightYYYY = Cryptopals.SchoofPsi19CircuitF4Data.y3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitF4Step16
