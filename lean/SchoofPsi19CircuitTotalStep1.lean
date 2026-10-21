import SchoofPsi19CircuitTotalData

namespace Cryptopals.SchoofPsi19CircuitTotalStep1
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19ScalarData.p17.z Cryptopals.SchoofPsi19ScalarData.p17.z = Cryptopals.SchoofPsi19CircuitTotalData.z2sq := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitTotalStep1
