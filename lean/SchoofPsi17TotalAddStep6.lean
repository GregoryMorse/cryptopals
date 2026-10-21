import SchoofPsi17TotalAddData

namespace Cryptopals.SchoofPsi17TotalAddStep6
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17JacobianSource.second.y Cryptopals.SchoofPsi17TotalAddData.z2cube = Cryptopals.SchoofPsi17TotalAddData.s1 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TotalAddStep6
