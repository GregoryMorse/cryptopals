import SchoofPsi17TotalAddData

namespace Cryptopals.SchoofPsi17TotalAddStep12
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17TotalAddData.u1 Cryptopals.SchoofPsi17TotalAddData.h2 = Cryptopals.SchoofPsi17TotalAddData.u1h2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TotalAddStep12
