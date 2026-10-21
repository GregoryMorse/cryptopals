import SchoofPsi19CircuitP16Data

namespace Cryptopals.SchoofPsi19CircuitP16Step15
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairScale 8 Cryptopals.SchoofPsi19CircuitP16Data.yyyy = Cryptopals.SchoofPsi19CircuitP16Data.eightYYYY := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP16Step15
