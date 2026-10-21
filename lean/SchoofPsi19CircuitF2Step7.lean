import SchoofPsi19CircuitF2Data

namespace Cryptopals.SchoofPsi19CircuitF2Step7
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19JacobianSource.curveA Cryptopals.SchoofPsi19CircuitF2Data.z4 = Cryptopals.SchoofPsi19CircuitF2Data.az4 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitF2Step7
