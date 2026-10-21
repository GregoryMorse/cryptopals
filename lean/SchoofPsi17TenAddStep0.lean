import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep0
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17ScalarData.two.z Cryptopals.SchoofPsi17ScalarData.two.z = Cryptopals.SchoofPsi17TenAddData.z1sq := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep0
