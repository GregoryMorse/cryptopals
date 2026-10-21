import SchoofPsi17FirstThirteenAddData

namespace Cryptopals.SchoofPsi17FirstThirteenAddStep17
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17FirstThirteenAddData.u1h2 Cryptopals.SchoofPsi17FirstThirteenAddData.x3 = Cryptopals.SchoofPsi17FirstThirteenAddData.u1h2X3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstThirteenAddStep17
