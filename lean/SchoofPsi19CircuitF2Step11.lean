import SchoofPsi19CircuitF2Data

namespace Cryptopals.SchoofPsi19CircuitF2Step11
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairScale 2 Cryptopals.SchoofPsi19CircuitF2Data.s = Cryptopals.SchoofPsi19CircuitF2Data.twoS := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitF2Step11
