import SchoofPsi19CircuitF8Data

namespace Cryptopals.SchoofPsi19CircuitF8Step15
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairScale 8 Cryptopals.SchoofPsi19CircuitF8Data.yyyy = Cryptopals.SchoofPsi19CircuitF8Data.eightYYYY := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitF8Step15
