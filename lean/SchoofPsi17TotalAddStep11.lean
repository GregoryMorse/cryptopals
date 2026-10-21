import SchoofPsi17TotalAddData

namespace Cryptopals.SchoofPsi17TotalAddStep11
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17TotalAddData.h Cryptopals.SchoofPsi17TotalAddData.h2 = Cryptopals.SchoofPsi17TotalAddData.h3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TotalAddStep11
