import SchoofPsi17TotalAddData

namespace Cryptopals.SchoofPsi17TotalAddStep0
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17JacobianSource.second.z Cryptopals.SchoofPsi17JacobianSource.second.z = Cryptopals.SchoofPsi17TotalAddData.z1sq := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TotalAddStep0
