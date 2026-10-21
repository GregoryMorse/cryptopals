import SchoofPsi17FirstThirteenAddData

namespace Cryptopals.SchoofPsi17FirstThirteenAddStep9
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17FirstThirteenAddData.s2 Cryptopals.SchoofPsi17FirstThirteenAddData.s1 = Cryptopals.SchoofPsi17FirstThirteenAddData.r := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstThirteenAddStep9
