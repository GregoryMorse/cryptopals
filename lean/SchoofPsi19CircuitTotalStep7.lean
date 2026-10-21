import SchoofPsi19CircuitTotalData

namespace Cryptopals.SchoofPsi19CircuitTotalStep7
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairMul Cryptopals.SchoofPsi19ScalarData.p17.y Cryptopals.SchoofPsi19CircuitTotalData.z1cube = Cryptopals.SchoofPsi19CircuitTotalData.s2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitTotalStep7
