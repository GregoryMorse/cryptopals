import SchoofPsi17FirstThirteenAddData

namespace Cryptopals.SchoofPsi17FirstThirteenAddStep19
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17FirstThirteenAddData.s1 Cryptopals.SchoofPsi17FirstThirteenAddData.h3 = Cryptopals.SchoofPsi17FirstThirteenAddData.s1h3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstThirteenAddStep19
