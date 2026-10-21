import SchoofPsi17TenAddData

namespace Cryptopals.SchoofPsi17TenAddStep5
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17ScalarData.eight.x Cryptopals.SchoofPsi17TenAddData.z1sq = Cryptopals.SchoofPsi17TenAddData.u2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TenAddStep5
