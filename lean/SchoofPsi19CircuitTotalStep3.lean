import SchoofPsi19CircuitTotalData

namespace Cryptopals.SchoofPsi19CircuitTotalStep3
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19ScalarData.p17.z Cryptopals.SchoofPsi19CircuitTotalData.z2sq = Cryptopals.SchoofPsi19CircuitTotalData.z2cube := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitTotalStep3
