import SchoofPsi19CircuitP17Data

namespace Cryptopals.SchoofPsi19CircuitP17Step9
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairSub Cryptopals.SchoofPsi19CircuitP17Data.s2 Cryptopals.SchoofPsi19CircuitP17Data.s1 = Cryptopals.SchoofPsi19CircuitP17Data.r := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP17Step9
