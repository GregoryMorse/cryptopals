import SchoofPsi19CircuitF2Data

namespace Cryptopals.SchoofPsi19CircuitF2Step17
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19JacobianSource.first.y Cryptopals.SchoofPsi19JacobianSource.first.z = Cryptopals.SchoofPsi19CircuitF2Data.yz := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitF2Step17
