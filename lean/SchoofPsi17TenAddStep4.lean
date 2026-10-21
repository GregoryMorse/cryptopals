import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep4
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17ScalarData.two.x Cryptopals.SchoofPsi17TenAddData.z2sq = Cryptopals.SchoofPsi17TenAddData.u1 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep4
