import SchoofPsi19CircuitF4Data

namespace Cryptopals.SchoofPsi19CircuitF4Step17
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19ScalarData.f2.y Cryptopals.SchoofPsi19ScalarData.f2.z = Cryptopals.SchoofPsi19CircuitF4Data.yz := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitF4Step17
