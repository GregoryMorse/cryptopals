import SchoofPsi19CircuitF8Data

namespace Cryptopals.SchoofPsi19CircuitF8Step14
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19CircuitF8Data.m Cryptopals.SchoofPsi19CircuitF8Data.sx3 = Cryptopals.SchoofPsi19CircuitF8Data.mx := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitF8Step14
