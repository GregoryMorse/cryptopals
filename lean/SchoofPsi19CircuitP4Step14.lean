import SchoofPsi19CircuitP4Data

namespace Cryptopals.SchoofPsi19CircuitP4Step14
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19CircuitP4Data.m Cryptopals.SchoofPsi19CircuitP4Data.sx3 = Cryptopals.SchoofPsi19CircuitP4Data.mx := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP4Step14
