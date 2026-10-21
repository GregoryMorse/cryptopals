import SchoofPsi17TotalAddData

namespace Cryptopals.SchoofPsi17TotalAddStep8
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17TotalAddData.u2 Cryptopals.SchoofPsi17TotalAddData.u1 = Cryptopals.SchoofPsi17TotalAddData.h := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TotalAddStep8
