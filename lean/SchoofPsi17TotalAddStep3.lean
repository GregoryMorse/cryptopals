import SchoofPsi17TotalAddData

namespace Cryptopals.SchoofPsi17TotalAddStep3
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17ScalarData.ten.z Cryptopals.SchoofPsi17TotalAddData.z2sq = Cryptopals.SchoofPsi17TotalAddData.z2cube := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TotalAddStep3
