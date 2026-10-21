import SchoofPsi19CircuitP17Data

namespace Cryptopals.SchoofPsi19CircuitP17Step15
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairScale 2 Cryptopals.SchoofPsi19CircuitP17Data.u1h2 = Cryptopals.SchoofPsi19CircuitP17Data.twoU1H2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP17Step15
