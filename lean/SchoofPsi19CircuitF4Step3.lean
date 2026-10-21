import SchoofPsi19CircuitF4Data

namespace Cryptopals.SchoofPsi19CircuitF4Step3
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19ScalarData.f2.x Cryptopals.SchoofPsi19CircuitF4Data.yy = Cryptopals.SchoofPsi19CircuitF4Data.xyy := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitF4Step3
