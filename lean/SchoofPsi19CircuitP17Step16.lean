import SchoofPsi19CircuitP17Data

namespace Cryptopals.SchoofPsi19CircuitP17Step16
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairSub Cryptopals.SchoofPsi19CircuitP17Data.rrH3 Cryptopals.SchoofPsi19CircuitP17Data.twoU1H2 = Cryptopals.SchoofPsi19CircuitP17Data.x3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP17Step16
