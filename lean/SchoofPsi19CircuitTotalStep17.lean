import SchoofPsi19CircuitTotalData

namespace Cryptopals.SchoofPsi19CircuitTotalStep17
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairSub Cryptopals.SchoofPsi19CircuitTotalData.u1h2 Cryptopals.SchoofPsi19CircuitTotalData.x3 = Cryptopals.SchoofPsi19CircuitTotalData.u1h2X3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitTotalStep17
