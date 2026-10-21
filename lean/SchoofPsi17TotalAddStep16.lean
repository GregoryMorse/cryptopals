import SchoofPsi17TotalAddData

namespace Cryptopals.SchoofPsi17TotalAddStep16
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17TotalAddData.rrH3 Cryptopals.SchoofPsi17TotalAddData.twoU1H2 = Cryptopals.SchoofPsi17TotalAddData.x3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TotalAddStep16
