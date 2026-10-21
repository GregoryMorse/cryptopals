import SchoofPsi17TotalAddData

namespace Cryptopals.SchoofPsi17TotalAddStep20
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17TotalAddData.rtimes Cryptopals.SchoofPsi17TotalAddData.s1h3 = Cryptopals.SchoofPsi17TotalAddData.y3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TotalAddStep20
