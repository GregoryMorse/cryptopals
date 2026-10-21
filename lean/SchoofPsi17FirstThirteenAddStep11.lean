import SchoofPsi17FirstThirteenAddData

namespace Cryptopals.SchoofPsi17FirstThirteenAddStep11
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairMul Cryptopals.SchoofPsi17FirstThirteenAddData.h Cryptopals.SchoofPsi17FirstThirteenAddData.h2 = Cryptopals.SchoofPsi17FirstThirteenAddData.h3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FirstThirteenAddStep11
