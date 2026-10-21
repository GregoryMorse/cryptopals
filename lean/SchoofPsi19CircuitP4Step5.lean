import SchoofPsi19CircuitP4Data

namespace Cryptopals.SchoofPsi19CircuitP4Step5
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19ScalarData.p2.z Cryptopals.SchoofPsi19ScalarData.p2.z = Cryptopals.SchoofPsi19CircuitP4Data.z2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitP4Step5
