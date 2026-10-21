import SchoofPsi17TotalAddData

namespace Cryptopals.SchoofPsi17TotalAddStep9
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17TotalAddData.s2 Cryptopals.SchoofPsi17TotalAddData.s1 = Cryptopals.SchoofPsi17TotalAddData.r := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TotalAddStep9
