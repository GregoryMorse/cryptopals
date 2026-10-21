import SchoofPsi19CircuitTotalData

namespace Cryptopals.SchoofPsi19CircuitTotalStep20
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi19JacobianSource.pairSub Cryptopals.SchoofPsi19CircuitTotalData.rtimes Cryptopals.SchoofPsi19CircuitTotalData.s1h3 = Cryptopals.SchoofPsi19CircuitTotalData.y3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi19CircuitTotalStep20
