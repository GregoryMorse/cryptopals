import SchoofPsi17TotalAddData

namespace Cryptopals.SchoofPsi17TotalAddStep7
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17ScalarData.ten.y Cryptopals.SchoofPsi17TotalAddData.z1cube = Cryptopals.SchoofPsi17TotalAddData.s2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TotalAddStep7
