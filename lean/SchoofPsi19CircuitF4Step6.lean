import SchoofPsi19CircuitF4Data

namespace Cryptopals.SchoofPsi19CircuitF4Step6
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19CircuitF4Data.z2 Cryptopals.SchoofPsi19CircuitF4Data.z2 = Cryptopals.SchoofPsi19CircuitF4Data.z4 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitF4Step6
