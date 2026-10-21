import SchoofPsi17TotalAddData

namespace Cryptopals.SchoofPsi17TotalAddStep15
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairScale 2 Cryptopals.SchoofPsi17TotalAddData.u1h2 = Cryptopals.SchoofPsi17TotalAddData.twoU1H2 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17TotalAddStep15
